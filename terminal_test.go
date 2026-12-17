package main_test

import (
	"bytes"
	"fmt"
	"io"
	"strings"
	"testing"

	jump "github.com/api-go/jump"
)

func TestTerminalEvidence(t *testing.T) {
	var log bytes.Buffer
	input, output, finish := jump.TerminalFixture(&log)
	input([]byte("echo hello\r"))
	output([]byte("echo hello\r\n"))
	input([]byte("\x1b["))
	input([]byte("A\r"))
	output([]byte("echo hello\r\n"))
	input([]byte("\x1b[200~echo 粘贴\x1b[201~\r"))
	output([]byte("\x1b[7mecho 粘贴\x1b[27m\r\n"))
	input([]byte("cat tes\t\r"))
	output([]byte("cat test.txt \r\n"))
	input([]byte("hidden-input\r"))
	output([]byte("\r\n"))
	input([]byte("private\x1b[Z\r"))
	output([]byte("\r\n"))
	input([]byte("no-output\r"))
	finish()
	entries := log.String()
	if strings.Count(entries, `"command":"echo hello"`) != 2 || !strings.Contains(entries, "echo 粘贴") || !strings.Contains(entries, "cat test.txt") || strings.Count(entries, "could not be reconstructed") != 3 {
		t.Fatal(entries)
	}
	for _, secret := range []string{"hidden-input", "private", "no-output"} {
		if strings.Contains(entries, secret) {
			t.Fatal("unverified input logged")
		}
	}
}

func TestHistoryRedraw(t *testing.T) {
	var log bytes.Buffer
	input, output, finish := jump.TerminalFixture(&log)
	output([]byte("user@host $ "))
	input([]byte("\x1b[A"))
	output([]byte("echo demo-2"))
	input([]byte("\x1b[A"))
	output([]byte("\x081"))
	input([]byte("\r"))
	output([]byte("\r\ndemo-1\r\nuser@host $ "))
	output([]byte("\x1b[?1049h"))
	input([]byte("private editor content\r"))
	output([]byte("private editor content\r\n\x1b[?1049l"))
	finish()
	if !strings.Contains(log.String(), `"command":"echo demo-1"`) || strings.Contains(log.String(), "private") {
		t.Fatal(log.String())
	}
}

func BenchmarkTerminalAudit(b *testing.B) {
	for _, n := range []int{1, 100, 1000} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			in, out := []byte("echo hello\r"), []byte("echo hello\r\nhello\r\n$ ")
			type stream struct{ input, output func([]byte) }
			terminals := make([]stream, n)
			for i := range terminals {
				input, output, finish := jump.TerminalFixture(io.Discard)
				output([]byte("$ "))
				terminals[i] = stream{input, output}
				b.Cleanup(finish)
			}
			b.ReportAllocs()
			i := 0
			for b.Loop() {
				t := terminals[i%n]
				t.input(in)
				t.output(out)
				i++
			}
		})
	}
}

func TestPasteAndBurst(t *testing.T) {
	var log bytes.Buffer
	input, output, finish := jump.TerminalFixture(&log)
	output([]byte("$ "))
	input([]byte("\x1b[20"))
	input([]byte("0~echo aa\necho bb\x1b[201~"))
	output([]byte("echo aa\r\n\recho bb"))
	if log.Len() != 0 {
		t.Fatal("logged paste before enter")
	}
	input([]byte("\r"))
	output([]byte("\x1b[A\r$ echo aa\r\n\recho bb\r\naa\r\nbb\r\n$ "))
	input([]byte("echo cc\recho dd\r"))
	output([]byte("echo cc\r\ncc\r\n$ echo dd\r\ndd\r\n$ "))
	input([]byte("\x1b[200~echo cancelled\necho cancelled\x1b[201~\x03"))
	finish()
	for _, cmd := range []string{"aa", "bb", "cc", "dd"} {
		if strings.Count(log.String(), `"command":"echo `+cmd+`"`) != 1 {
			t.Fatal(log.String())
		}
	}
	if strings.Contains(log.String(), "cancelled") {
		t.Fatal(log.String())
	}
}
