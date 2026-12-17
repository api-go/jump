package main

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/LeeEirc/terminalparser"
	"golang.org/x/crypto/ssh"
)

// Only interactive shells and recorded PTY programs allocate a VT. Feed it server output, never
// keystrokes. Input tells us when editing starts and when a line is submitted.
type shellAudit struct {
	dir                     string
	program                 bool
	commandID               string
	client                  *ssh.Client
	replay                  *replay
	edit                    *editSnapshot
	mu                      sync.Mutex
	log                     *slog.Logger
	vt                      *terminalparser.TerminalVT
	width, height           uint16
	prompt                  string
	editing, prevCR, closed bool
	pending                 []submission
	typed                   []byte
	pasting, overflow       bool
}

// Check the echo against a digest for plain input. In particular, an
// early submission can arrive before the remote login banner.
type submission struct {
	prompt          string
	digest          [32]byte
	length, skipped int
	queued          bool
}

func (a *shellAudit) resetLine() {
	clear(a.typed)
	a.typed = a.typed[:0]
	a.editing = false
	a.pasting = false
	a.overflow = false
}

func newShellAudit(log *slog.Logger) *shellAudit { return &shellAudit{log: log, width: 80, height: 24} }

func (a *shellAudit) resize(kind string, payload []byte) {
	if kind == "pty-req" {
		var request struct {
			Term                            string
			Width, Height, PixelsX, PixelsY uint32
			Modes                           string
		}
		if ssh.Unmarshal(payload, &request) == nil {
			a.setSize(request.Width, request.Height)
		}
		return
	}
	var window struct{ Width, Height, PixelsX, PixelsY uint32 }
	if ssh.Unmarshal(payload, &window) == nil {
		a.setSize(window.Width, window.Height)
	}
}

func (a *shellAudit) setSize(width, height uint32) {
	if width == 0 || height == 0 {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	// Bound allocations even if a client advertises an unreasonable window.
	a.width, a.height = uint16(min(width, 512)), uint16(min(height, 200))
	if a.vt != nil {
		if a.replay != nil {
			a.replay.frame("r", fmt.Sprintf("%dx%d", a.width, a.height))
		}
		if err := a.vt.Resize(a.width, a.height, 0, 0); err != nil {
			a.gap("resize")
		}
	}
}

// A PTY with an explicit exec request can run a TUI. Record the display
// without treating that program's key bindings as shell commands.
func (a *shellAudit) startProgram(cmd, id string) {
	if !a.start() {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return
	}
	a.program = true
	a.commandID = id
	a.markProgram()
	a.prepareEdit(strings.TrimSpace(cmd))
	if a.edit != nil {
		a.edit.confirmed = true
		a.edit.commandID = id
	}
}

func (a *shellAudit) start() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return false
	}
	if a.vt == nil {
		var err error
		if a.dir != "" {
			a.replay = newReplay(a.dir, a.log, a.width, a.height)
		}
		a.vt, err = terminalparser.New(terminalparser.WithSize(a.width, a.height), terminalparser.WithMaxScrollback(0), terminalparser.WithUnwrap(true))
		if err != nil {
			a.gap("parser")
			return false
		}
	}
	return true
}

func (a *shellAudit) gap(reason string) {
	a.commandID = ""
	a.log.Info("terminal input could not be reconstructed", "reason", reason)
}

var pasteStart = []byte("\x1b[200~")
var pasteEnd = []byte("\x1b[201~")

// Readline can repaint the same lines twice while accepting a paste. Queue
// fingerprints only after Enter, never when a paste is cancelled or previewed.
func (a *shellAudit) submit() {
	defer a.resetLine()
	if a.overflow {
		a.gap("limit")
		return
	}
	text := a.typed
	if a.edit != nil && !a.edit.entered {
		a.completeEdit()
	}
	if bytes.Contains(text, pasteStart) {
		text = bytes.ReplaceAll(text, pasteStart, nil)
		defer clear(text)
		text = bytes.ReplaceAll(text, pasteEnd, nil)
		defer clear(text)
	}
	if a.replay != nil && len(a.pending) == 0 && !bytes.ContainsAny(text, "\n\r") {
		command := strings.TrimSpace(string(text))
		if strings.ContainsAny(command, "\t\x1b\x7f") {
			row, _ := a.vt.CursorRow()
			command = strings.TrimSpace(strings.TrimPrefix(row, a.prompt))
		}
		a.prepareEdit(command)
	}
	for part := range bytes.Lines(text) {
		if len(a.pending) >= 64 {
			a.gap("limit")
			return
		}
		part = bytes.Trim(part, " \n\r")
		if len(part) == 0 {
			continue
		}
		line := submission{prompt: a.prompt, queued: len(a.pending) > 0}
		if bytes.IndexFunc(part, func(r rune) bool { return r < 32 || r == 127 }) < 0 {
			line.length = len(part)
			line.digest = sha256.Sum256(part)
		}
		a.pending = append(a.pending, line)
	}
}

func (a *shellAudit) observe(data []byte) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.vt == nil || a.program {
		return
	}
	if alt, err := a.vt.IsScreenAlternate(); err != nil || alt {
		return
	}
	for _, b := range data {
		skip := a.prevCR && b == '\n'
		a.prevCR = b == '\r'
		if skip {
			continue
		}
		if b == 3 {
			a.resetLine()
			continue
		}
		if b == '\r' || b == '\n' {
			if !a.pasting {
				if a.editing {
					a.submit()
				}
				continue
			}
			b = '\n'
		}
		if !a.editing {
			a.prompt, _ = a.vt.CursorRow()
			a.editing = true
		}
		if len(a.typed) >= 64<<10 {
			a.overflow = true
			a.pasting = false
			continue
		}
		a.typed = append(a.typed, b)
		if b == '~' {
			if bytes.HasSuffix(a.typed, pasteStart) {
				a.pasting = true
			}
			if bytes.HasSuffix(a.typed, pasteEnd) {
				a.pasting = false
			}
		}
	}
}

// Check only the current echoed command, never raw user input or earlier rows.
func (a *shellAudit) match(line *submission, row string) string {
	text := strings.TrimSpace(row)
	if len(text) < line.length && len(line.prompt)+line.length >= int(a.width) {
		if rows, err := a.vt.ScreenRows(); err == nil && len(rows) > 0 {
			last := strings.TrimSpace(rows[len(rows)-1])
			if strings.HasSuffix(last, text) && text != "" {
				text = last
			}
		}
	}
	if len(text) < line.length {
		return ""
	}
	candidate := text[len(text)-line.length:]
	if sha256.Sum256([]byte(candidate)) != line.digest {
		return ""
	}
	return candidate
}

func (a *shellAudit) output(data []byte) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.vt == nil {
		return
	}
	if a.replay != nil {
		a.replay.output(data)
	}
	// Examine only submitted lines. Bulk output and screen repaint go through
	// a single native write per SSH read, not one call per byte.
	for len(a.pending) > 0 {
		end := bytes.IndexByte(data, '\n')
		if end < 0 {
			break
		}
		a.vt.Write(data[:end])
		line := &a.pending[0]
		row, err := a.vt.CursorRow()
		alternate, _ := a.vt.IsScreenAlternate()
		retry := false
		cmd := strings.TrimSpace(strings.TrimPrefix(row, line.prompt))
		switch {
		case err != nil || alternate:
			a.gap("parser")
		case line.length > 0:
			if matched := a.match(line, row); matched != "" {
				a.command(matched)
			} else if (line.prompt == "" || line.queued) && line.skipped < 16 && row != "" {
				line.skipped++
				retry = true
			} else {
				a.gap("no_echo")
			}
		case !strings.HasPrefix(row, line.prompt):
			a.gap("redraw")
		case cmd == "":
			a.gap("no_echo")
		default:
			a.command(cmd)
		}
		if !retry {
			a.pending = a.pending[1:]
		}
		a.vt.Write(data[end : end+1])
		data = data[end+1:]
	}
	if len(data) > 0 {
		a.vt.Write(data)
	}
	if a.edit != nil || a.commandID != "" {
		alt, _ := a.vt.IsScreenAlternate()
		if alt {
			a.markProgram()
			if a.edit != nil {
				a.edit.entered = true
			}
		} else if a.edit != nil && a.edit.entered {
			a.completeEdit()
		}
	}
}

// Link only full-screen transitions and explicit PTY programs to a recording.
// The saved event must also exist before a viewer offers playback.
func (a *shellAudit) markProgram() {
	if a.replay != nil && !a.replay.stopped && a.commandID != "" {
		a.log.Info("terminal program started", "commandID", a.commandID, "replayID", a.replay.key, "offset", max(0, time.Since(a.replay.start).Seconds()-0.25))
	}
	a.commandID = ""
}

func (a *shellAudit) command(cmd string) {
	if a.replay != nil && !a.replay.stopped {
		a.commandID = newID()
		if a.edit != nil && a.edit.command == cmd {
			a.edit.confirmed = true
			a.edit.commandID = a.commandID
		}
		a.log.Info("terminal line submitted", "command", cmd, "input", "vt", "commandID", a.commandID)
		return
	}
	a.log.Info("terminal line submitted", "command", cmd, "input", "vt")
}

func (a *shellAudit) finish() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.closed = true
	a.completeEdit()
	if a.replay != nil {
		a.replay.end(false)
	}
	a.resetLine()
	for range a.pending {
		a.gap("no_echo")
	}
	a.pending = nil
	if a.vt != nil {
		a.vt.Close()
		a.vt = nil
	}
}
