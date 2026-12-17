package main

import (
	"bufio"
	"io"
	"maps"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/api-go/cast"
	"github.com/api-go/file"
)

type activity struct {
	Connected string
	IP        string
	User      string
	Node      string
	Used      string
}

func (s *server) history(w http.ResponseWriter, r *http.Request) {
	f, err := file.Open(s.config.Load().AuditPath)
	if err != nil {
		http.Error(w, "audit unavailable", 503)
		return
	}
	defer f.Close()
	scope := scopeOf(r)
	view := scope.view(s.config.Load().policy)
	visible := map[string]bool{}
	if scope != nil {
		for key := range view.Nodes {
			visible[key] = true
		}
		s.mu.Lock()
		for key, node := range s.temporary {
			if scope[node.group] {
				visible[key] = true
			}
		}
		s.mu.Unlock()
	}
	q := r.URL.Query()
	page := max(1, cast.Int(q.Get("page")))
	from, until := cast.Int64(q.Get("from")), cast.Int64(q.Get("until"))
	size := cast.Int(q.Get("pagesize"))
	if size < 1 || size > 500 {
		size = 25
	}
	nodes, people := map[string]activity{}, map[string]activity{}
	summary := r.URL.Path == "/api/activity"
	events := map[string]bool{}
	type position struct {
		offset int64
		length int
	}
	var records []position
	var offset int64
	scan := bufio.NewScanner(f)
	scan.Buffer(make([]byte, 65536), 16<<20)
	for scan.Scan() {
		line := position{offset, len(scan.Bytes())}
		offset += int64(line.length) + 1
		if r.Context().Err() != nil {
			return
		}
		var event struct{ Time, Msg, Operator, Administrator, KeyID, NodeID, OperatorID, Node, Source string }
		if cast.UnmarshalJSON(scan.Bytes(), &event) != nil {
			continue
		}
		if summary {
			if event.NodeID != "" {
				event.Node = event.NodeID
			}
			if event.OperatorID != "" {
				event.Operator = event.OperatorID
			}
			if scope != nil {
				if !visible[event.Node] {
					continue
				}
				if event.Operator != "" {
					if _, ok := view.Operators[event.Operator]; !ok {
						continue
					}
				}
			}
			ip, _, _ := net.SplitHostPort(event.Source)
			node := nodes[event.Node]
			switch event.Msg {
			case "node online":
				node.Connected = event.Time
				node.IP = ip
			case "session opened":
				node.Used = event.Time
				node.User = event.Operator
				people[event.Operator] = activity{Connected: event.Time, IP: ip, Node: event.Node, Used: event.Time, User: event.Operator}
			case "command requested", "terminal line submitted", "file transfer":
				person := people[event.Operator]
				person.Node, person.Used, person.User = event.Node, event.Time, event.Operator
				people[event.Operator] = person
				node.User, node.Used = event.Operator, event.Time
			default:
				continue
			}
			nodes[event.Node] = node
			continue
		}
		events[event.Msg] = true
		user := event.Operator
		if user == "" {
			user = event.Administrator
		}
		if user == "" {
			user = event.KeyID
		}
		if q.Get("user") != "" && user != q.Get("user") && event.OperatorID != q.Get("user") || q.Get("node") != "" && event.Node != q.Get("node") && event.NodeID != q.Get("node") || q.Get("event") != "" && event.Msg != q.Get("event") {
			continue
		}
		timestamp, err := time.Parse(time.RFC3339Nano, event.Time)
		if err != nil || timestamp.UnixMilli() < from || until > 0 && timestamp.UnixMilli() >= until {
			continue
		}
		if search := q.Get("search"); search != "" && !strings.Contains(strings.ToLower(scan.Text()), strings.ToLower(search)) {
			continue
		}
		records = append(records, line)
	}
	if scan.Err() != nil {
		http.Error(w, "audit read failed", 500)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if summary {
		payload, _ := cast.ToJSONBytes(map[string]any{"nodes": nodes, "operators": people})
		w.Write(payload)
		return
	}
	end := len(records) - min(page-1, len(records)/size+1)*size
	end = max(0, end)
	result := make([]string, 0, size)
	for index := end - 1; index >= max(0, end-size); index-- {
		entry := records[index]
		data := make([]byte, entry.length)
		if _, err := io.ReadFull(io.NewSectionReader(f, entry.offset, int64(entry.length)), data); err != nil {
			http.Error(w, "audit changed during read", 500)
			return
		}
		result = append(result, string(data))
	}
	payload, _ := cast.ToJSONBytes(map[string]any{"events": slices.Sorted(maps.Keys(events)), "total": len(records), "lines": result})
	w.Write(payload)
}
