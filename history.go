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

// Keep a merged detail request within typical HTTP request-line limits.
const maxMergedConnections = 50

type sessionOrigin struct {
	ip, operator, node string
}

type execCandidate struct {
	origin                  sessionOrigin
	opened                  time.Time
	opens, requests, closes int
	excluded                bool
}

func (c *execCandidate) eligible() bool {
	return !c.excluded && c.opens == 1 && c.requests == 1 && c.closes == 1 &&
		c.origin.ip != "" && c.origin.operator != "" && c.origin.node != ""
}

type activity struct {
	Connected string
	IP        string
	User      string
	Node      string
	Used      string
}

func auditCategory(message string) string {
	switch message {
	case "file open failed", "file transfer", "file audit interrupted":
		return "file"
	case "terminal program started", "terminal replay saved", "terminal replay failed", "editor diff saved", "editor diff unavailable", "access rejected", "session rejected", "target connection failed", "session opened", "session exit", "session closed", "command requested", "terminal line submitted", "terminal input could not be reconstructed":
		return "session"
	default:
		return "management"
	}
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
	category := q.Get("category")
	connections := make(map[string]bool)
	for _, id := range q["connection"] {
		if id != "" {
			connections[id] = true
		}
	}
	if len(connections) > maxMergedConnections {
		http.Error(w, "too many connections", 400)
		return
	}
	grouped := category == "session" && len(connections) == 0
	merge := grouped && q.Get("merge") == "1" && q.Get("event") == ""
	candidates := make(map[string]*execCandidate)
	type login struct {
		first   position
		count   int
		unknown int
		matched bool
		members []string
	}
	logins := map[string]*login{}
	users, aliases := map[string]bool{}, map[string]bool{}
	search := strings.ToLower(q.Get("search"))
	var media []map[string]any
	var records []position
	var loginKeys []string
	var offset int64
	scan := bufio.NewScanner(f)
	scan.Buffer(make([]byte, 65536), 16<<20)
	for scan.Scan() {
		line := position{offset, len(scan.Bytes())}
		offset += int64(line.length) + 1
		if r.Context().Err() != nil {
			return
		}
		var event struct {
			Time, Msg, Operator, Administrator, KeyID, NodeID, OperatorID, Node, Source, Connection, Command string
			Status                                                                                           int
		}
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
		if len(connections) > 0 && !connections[event.Connection] {
			continue
		}
		if len(connections) > 0 && (event.Msg == "terminal program started" || event.Msg == "terminal replay saved" || event.Msg == "editor diff saved") {
			var info map[string]any
			if cast.UnmarshalJSON(scan.Bytes(), &info) == nil {
				media = append(media, info)
			}
		}
		// Only allocate merge state for the requested period. A channel with
		// activity outside the period or in another category stays separate.
		if category != "" && auditCategory(event.Msg) != category {
			if c := candidates[event.Connection]; c != nil {
				c.excluded = true
			}
			continue
		}
		timestamp, err := time.Parse(time.RFC3339Nano, event.Time)
		if err != nil || timestamp.UnixMilli() < from || until > 0 && timestamp.UnixMilli() >= until {
			if c := candidates[event.Connection]; c != nil {
				c.excluded = true
			}
			continue
		}
		if merge && event.Connection != "" {
			c := candidates[event.Connection]
			if c == nil {
				c = &execCandidate{excluded: event.Msg != "session opened"}
				candidates[event.Connection] = c
			}
			switch event.Msg {
			case "session opened":
				c.opens++
				ip, _, _ := net.SplitHostPort(event.Source)
				c.origin = sessionOrigin{ip, event.OperatorID, event.NodeID}
				c.opened = timestamp
			case "command requested":
				c.requests++
			case "session closed":
				c.closes++
			case "session exit":
				if event.Status != 0 {
					c.excluded = true
				}
			default:
				c.excluded = true
			}
		}
		events[event.Msg] = true
		user := event.Operator
		if user == "" {
			user = event.Administrator
		}
		if user == "" {
			user = event.KeyID
		}
		if user != "" {
			users[user] = true
		}
		if event.Node != "" {
			aliases[event.Node] = true
		}
		if q.Get("nodeID") != "" && event.NodeID != q.Get("nodeID") || q.Get("userID") != "" && event.OperatorID != q.Get("userID") {
			continue
		}
		if q.Get("user") != "" && user != q.Get("user") && event.OperatorID != q.Get("user") || q.Get("node") != "" && event.Node != q.Get("node") && event.NodeID != q.Get("node") || q.Get("event") != "" && event.Msg != q.Get("event") {
			continue
		}
		matches := search == "" || strings.Contains(strings.ToLower(scan.Text()), search)
		if grouped && event.Connection != "" {
			key := event.Connection
			item := logins[key]
			if item == nil {
				item = &login{first: line}
				logins[key] = item
			}
			if event.Command != "" {
				item.count++
			}
			if event.Msg == "terminal input could not be reconstructed" {
				item.unknown++
			}
			if !matches || item.matched {
				continue
			}
			item.matched = true
			line = item.first
		} else if !matches {
			continue
		}
		if grouped {
			loginKeys = append(loginKeys, event.Connection)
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
	if merge {
		// Traverse newest first so a batch retains its latest start time.
		type batch struct {
			head   *login
			oldest time.Time
		}
		recent := map[sessionOrigin]batch{}
		for i := len(loginKeys) - 1; i >= 0; i-- {
			id := loginKeys[i]
			c := candidates[id]
			item := logins[id]
			if c == nil || !c.eligible() || item.count != 1 || c.opened.IsZero() {
				continue
			}
			b := recent[c.origin]
			gap := b.oldest.Sub(c.opened)
			if b.head == nil || gap < 0 || gap > 5*time.Minute || len(b.head.members) >= maxMergedConnections {
				b.head = item
			} else {
				item.matched = false
				b.head.count++
			}
			b.head.members = append(b.head.members, id)
			b.oldest = c.opened
			recent[c.origin] = b
		}
		n := 0
		for i, id := range loginKeys {
			if id != "" && !logins[id].matched {
				continue
			}
			records[n], loginKeys[n] = records[i], id
			n++
		}
		records = records[:n]
	}
	end := len(records) - min(page-1, len(records)/size+1)*size
	end = max(0, end)
	result := make([]string, 0, size)
	summaries := map[string]any{}
	for i := end - 1; i >= max(0, end-size); i-- {
		index := i
		if len(connections) > 0 {
			index = len(records) - 1 - i
		}
		entry := records[index]
		if grouped {
			key := loginKeys[index]
			if item := logins[key]; item != nil {
				summary := map[string]any{"commands": item.count, "unresolved": item.unknown}
				if len(item.members) > 1 {
					summary["connections"] = item.members
				}
				summaries[key] = summary
			}
		}
		data := make([]byte, entry.length)
		if _, err := io.ReadFull(io.NewSectionReader(f, entry.offset, int64(entry.length)), data); err != nil {
			http.Error(w, "audit changed during read", 500)
			return
		}
		result = append(result, string(data))
	}

	payload, _ := cast.ToJSONBytes(map[string]any{"media": media, "sessions": summaries, "users": slices.Sorted(maps.Keys(users)), "nodes": slices.Sorted(maps.Keys(aliases)), "events": slices.Sorted(maps.Keys(events)), "total": len(records), "lines": result})
	w.Write(payload)
}
