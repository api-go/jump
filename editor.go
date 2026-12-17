package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"path"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/aymanbagabas/go-udiff"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

// A direct vi/vim invocation with one literal file. Never evaluate shell text,
// expand globs, run sudo, or assume SFTP's working directory is the shell's.
var editorCommand = regexp.MustCompile(`^(?:/usr/bin/|/bin/)?(?:vi|vim)(?:[ \t]+(?:-n|-N|-Nu NONE|-u NONE|-i NONE|--))*[ \t]+([^ \t]+)$`)
var literalFile = regexp.MustCompile(`^~?/[-a-zA-Z0-9_./+@\p{L}]+$`)

const maxSnapshot = 128 << 10

type editSnapshot struct {
	command, path, commandID string
	before                   []byte
	confirmed, entered       bool
}

func readSnapshot(client *ssh.Client, name string, allowNew bool) ([]byte, bool) {
	// A separate read-only SFTP subsystem on the existing authenticated SSH
	// transport. Failure must not prevent the operator using the terminal.
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	result := make(chan []byte)
	go func() {
		var data []byte
		defer func() {
			select {
			case result <- data:
			case <-ctx.Done():
				clear(data)
			}
		}()
		ch, requests, err := client.OpenChannel("session", nil)
		if err != nil {
			return
		}
		defer ch.Close()
		stop := context.AfterFunc(ctx, func() { ch.Close() })
		defer stop()
		go ssh.DiscardRequests(requests)
		ok, err := ch.SendRequest("subsystem", true, ssh.Marshal(struct{ Name string }{"sftp"}))
		if err != nil || !ok {
			return
		}
		c, err := sftp.NewClientPipe(ch, ch, sftp.UseConcurrentReads(false))
		if err != nil {
			return
		}
		defer c.Close()
		if strings.HasPrefix(name, "~/") {
			home, err := c.Getwd()
			if err != nil {
				return
			}
			name = path.Join(home, name[2:])
		}
		canonical, err := c.RealPath(path.Dir(name))
		if err != nil || canonical != path.Dir(name) {
			return
		}
		for _, root := range []string{"/dev/", "/proc/", "/sys/"} {
			if strings.HasPrefix(name, root) {
				return
			}
		}
		info, err := c.Lstat(name)
		if err != nil {
			if allowNew && os.IsNotExist(err) {
				data = []byte{}
			}
			return
		}
		if !info.Mode().IsRegular() || info.Size() > maxSnapshot {
			return
		}
		f, err := c.Open(name)
		if err != nil {
			return
		}
		defer f.Close()
		raw, err := io.ReadAll(io.LimitReader(f, maxSnapshot+1))
		if err != nil || len(raw) > maxSnapshot || bytes.IndexByte(raw, 0) >= 0 || !utf8.Valid(raw) || bytes.Count(raw, []byte{'\n'}) > 4096 {
			clear(raw)
			return
		}
		data = raw
	}()
	select {
	case <-ctx.Done():
		return nil, false
	case data := <-result:
		return data, data != nil
	}
}

func (a *shellAudit) prepareEdit(command string) {
	if a.replay == nil || a.client == nil || a.edit != nil {
		return
	}
	m := editorCommand.FindStringSubmatch(command)
	if m == nil {
		return
	}
	name := m[1]
	if !literalFile.MatchString(name) || path.Clean(name) != name || strings.Contains(name, "/../") {
		return
	}
	before, ok := readSnapshot(a.client, name, true)
	if ok {
		a.edit = &editSnapshot{command: command, path: name, before: before}
	}
}

func (a *shellAudit) completeEdit() {
	e := a.edit
	a.edit = nil
	if e == nil {
		return
	}
	defer clear(e.before)
	if !e.confirmed || !e.entered {
		return
	}
	after, ok := readSnapshot(a.client, e.path, false)
	if !ok {
		a.log.Info("editor diff unavailable", "path", e.path)
		return
	}
	defer clear(after)
	if bytes.Equal(e.before, after) {
		return
	}
	diff := udiff.Unified(e.path, e.path, string(e.before), string(after))
	m := mediaFile{dir: a.replay.dir, key: newID(), kind: "diff"}
	m.buf.WriteString(diff)
	if m.commit() != nil {
		a.log.Warn("editor diff unavailable", "path", e.path)
		return
	}
	a.log.Info("editor diff saved", "path", e.path, "diffID", m.key, "commandID", e.commandID)
}
