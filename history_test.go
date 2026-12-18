package main_test

import (
	"fmt"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/api-go/cast"
	"github.com/api-go/file"
	jump "github.com/api-go/jump"
)

func TestMergeExec(t *testing.T) {
	var log strings.Builder
	add := func(id, ip, user, node string, minute int, extra string) {
		messages := []string{"session opened", "command requested", "session exit", "session closed"}
		if extra != "" {
			messages = append(messages, extra)
		}
		for _, msg := range messages {
			e := map[string]any{"msg": msg, "time": time.Unix(int64(minute*60), 0).UTC().Format(time.RFC3339), "source": fmt.Sprintf("%s:%d", ip, 3000+minute), "operatorID": user, "nodeID": node, "connection": id}
			if msg == "command requested" {
				e["command"] = "echo " + id
			}
			line, err := cast.ToJSON(e)
			if err != nil {
				t.Fatal(err)
			}
			log.WriteString(line + "\n")
		}
	}
	const ip = "192.0.2.1"
	add("a", ip, "u", "n", 1, "")
	add("b", ip, "u", "n", 6, "")
	add("otherIP", "192.0.2.2", "u", "n", 7, "")
	add("otherUser", ip, "x", "n", 8, "")
	add("otherNode", ip, "u", "y", 9, "")
	add("media", ip, "u", "n", 10, "terminal replay saved")
	add("c", ip, "u", "n", 11, "")
	add("d", ip, "u", "n", 17, "")
	add("multi", ip, "u", "n", 18, "session opened")
	add("shell", ip, "u", "n", 19, "terminal line submitted")
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	if err := file.Write(path, log.String()); err != nil {
		t.Fatal(err)
	}
	handler := jump.HistoryFixture(path)
	type response struct {
		Total    int
		Lines    []string
		Sessions map[string]struct {
			Commands    int
			Connections []string
		}
	}
	query := func(params string) response {
		t.Helper()
		w := httptest.NewRecorder()
		handler(w, httptest.NewRequest("GET", "/api/audit?"+params, nil))
		var r response
		if w.Code != 200 || cast.UnmarshalJSON(w.Body.Bytes(), &r) != nil {
			t.Fatal(w.Body.String())
		}
		return r
	}
	if r := query("category=session"); r.Total != 10 {
		t.Fatal(r)
	}
	r := query("category=session&merge=1&page=2&pagesize=3")
	group := r.Sessions["c"]
	if r.Total != 8 || group.Commands != 3 || strings.Join(group.Connections, ",") != "c,b,a" {
		t.Fatal(r)
	}
	if r := query("category=session&merge=1&search=echo+b"); r.Total != 1 || r.Sessions["b"].Commands != 1 {
		t.Fatal(r)
	}
	if r := query("connection=c&connection=a&connection=b"); r.Total != 12 || !strings.Contains(r.Lines[1], "echo a") || !strings.Contains(r.Lines[9], "echo c") {
		t.Fatal(r)
	}
}
