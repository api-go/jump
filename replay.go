package main

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/api-go/cast"
	"github.com/api-go/file"
	"github.com/api-go/safe"
)

// All recording decisions use the same pair of memberships as SSH authorization.
// A session keeps the decision made when it was opened.
func (s *server) recording(alias, operator string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg := s.config.Load()
	if cfg.AuditPath == "" {
		return "", false
	}
	for id, g := range cfg.Groups {
		if !g.Replay || !slices.Contains(g.Operators, operator) {
			continue
		}
		if n := s.temporary[alias]; n != nil && n.group == id || slices.Contains(g.Nodes, alias) {
			return cfg.AuditPath + ".media", true
		}
	}
	return "", false
}

// Independent compressed, encrypted blocks bound memory even on long sessions.
const blockSize = 128 << 10
const maxRecording = 64 << 20

type mediaFile struct {
	dir, key, kind string
	f              *os.File
	buf            bytes.Buffer
}

var zipped = sync.Pool{New: func() any { w, _ := gzip.NewWriterLevel(io.Discard, gzip.BestSpeed); return w }}

func (m *mediaFile) flush() error {
	if m.buf.Len() == 0 {
		return nil
	}
	if m.f == nil {
		if err := os.MkdirAll(m.dir, 0700); err != nil {
			return err
		}
		f, err := os.CreateTemp(m.dir, ".record-")
		if err != nil {
			return err
		}
		m.f = f
	}
	var b bytes.Buffer
	z := zipped.Get().(*gzip.Writer)
	z.Reset(&b)
	_, err := z.Write(m.buf.Bytes())
	if err != nil {
		return err
	}
	if err = z.Close(); err != nil {
		return err
	}
	z.Reset(io.Discard)
	zipped.Put(z)
	clear(m.buf.Bytes())
	m.buf.Reset()
	encrypted, err := confAES.EncryptAndEraseAutoIV(b.Bytes())
	if err != nil {
		return err
	}
	if err = binary.Write(m.f, binary.BigEndian, uint32(len(encrypted))); err != nil {
		return err
	}
	_, err = m.f.Write(encrypted)
	return err
}
func (m *mediaFile) discard() {
	clear(m.buf.Bytes())
	if m.f != nil {
		m.f.Close()
		os.Remove(m.f.Name())
		m.f = nil
	}
}
func (m *mediaFile) commit() error {
	defer m.discard()
	if err := m.flush(); err != nil {
		return err
	}
	if m.f == nil {
		return io.ErrUnexpectedEOF
	}
	if err := m.f.Close(); err != nil {
		return err
	}
	return file.Move(m.f.Name(), filepath.Join(m.dir, m.key+"."+m.kind))
}

type replay struct {
	mediaFile
	log     *slog.Logger
	start   time.Time
	total   int
	stopped bool
	tail    []byte
}

func newReplay(dir string, log *slog.Logger, width, height uint16) *replay {
	r := &replay{mediaFile: mediaFile{dir: dir, key: newID(), kind: "cast"}, log: log, start: time.Now()}
	fmt.Fprintf(&r.buf, "{\"version\":2,\"width\":%d,\"height\":%d,\"timestamp\":%d}\n", width, height, r.start.Unix())
	return r
}
func (r *replay) frame(kind, text string) {
	if r.stopped {
		return
	}
	data, err := cast.ToJSONBytes([]any{time.Since(r.start).Seconds(), kind, text})
	if err != nil {
		r.fail()
		return
	}
	if r.total+len(data)+1 > maxRecording {
		r.end(true)
		return
	}
	r.total += len(data) + 1
	r.buf.Write(data)
	r.buf.WriteByte('\n')
	if r.buf.Len() >= blockSize && r.flush() != nil {
		r.fail()
	}
}
func (r *replay) output(data []byte) {
	if r.stopped {
		return
	}
	if len(r.tail) > 0 {
		data = append(r.tail, data...)
		r.tail = nil
	}
	for i := len(data) - 1; i >= 0 && i >= len(data)-utf8.UTFMax; i-- {
		if utf8.RuneStart(data[i]) {
			if !utf8.FullRune(data[i:]) {
				r.tail = bytes.Clone(data[i:])
				data = data[:i]
			}
			break
		}
	}
	if len(data) > 0 {
		r.frame("o", string(data))
	}
}
func (r *replay) fail() {
	r.stopped = true
	r.discard()
	r.log.Warn("terminal replay failed")
}
func (r *replay) end(truncated bool) {
	if r.stopped {
		return
	}
	r.stopped = true
	if r.commit() != nil {
		r.fail()
		return
	}
	r.log.Info("terminal replay saved", "replayID", r.key, "truncated", truncated)
}

func (s *server) media(w http.ResponseWriter, r *http.Request) {
	id, kind := r.PathValue("id"), r.PathValue("kind")
	cfg := s.config.Load()
	if !validID.MatchString(id) || cfg.AuditPath == "" || (kind != "cast" && kind != "diff") {
		http.NotFound(w, r)
		return
	}
	f, err := file.Open(filepath.Join(cfg.AuditPath+".media", id+"."+kind))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	s.audit.Info("audit media accessed", "administrator", r.Header.Get("X-Jump-Actor"), "mediaID", id, "kind", kind)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	for {
		var size uint32
		err = binary.Read(f, binary.BigEndian, &size)
		if err == io.EOF {
			return
		}
		if err != nil || size == 0 || size > 2<<20 {
			break
		}
		encrypted := make([]byte, size)
		if _, err = io.ReadFull(f, encrypted); err != nil {
			break
		}
		block, err := confAES.DecryptBytes(encrypted)
		if err != nil {
			break
		}
		z, err := gzip.NewReader(bytes.NewReader(block))
		if err != nil {
			safe.ZeroMemory(block)
			break
		}
		_, err = io.Copy(w, io.LimitReader(z, 2<<20))
		z.Close()
		safe.ZeroMemory(block)
		if err != nil {
			break
		}
	}
	panic(http.ErrAbortHandler)
}
