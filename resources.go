package main

import (
	"io"
	"maps"
	"net/http"

	"github.com/api-go/cast"
)

func (s *server) resources(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Name                                 string
		AllowTemporary, Replay               bool
		Nodes, Operators, PublicKeys, Groups []string
	}
	if r.Method != "GET" {
		if r.Header.Get("Content-Type") != "application/json" {
			http.Error(w, "JSON required", 400)
			return
		}
		if r.Method != "DELETE" {
			body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
			if err != nil || cast.UnmarshalJSON(body, &input) != nil {
				http.Error(w, "invalid resource", 400)
				return
			}
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	view := scopeOf(r).view(s.config.Load().policy)
	if r.Method == "GET" {
		sendJSON(w, view.Groups)
		return
	}
	next := policy{view.Nodes, maps.Clone(view.Operators), maps.Clone(view.Groups)}
	if next.Groups == nil {
		next.Groups = map[string]groupConfig{}
	}
	if next.Operators == nil {
		next.Operators = map[string]operatorConfig{}
	}
	key := r.URL.Query().Get("id")
	if r.Method == "POST" {
		key = newID()
	} else if _, ok := next.Groups[key]; !ok {
		http.NotFound(w, r)
		return
	}
	if r.URL.Path == "/api/operators" {
		next.Operators[key] = operatorConfig{Name: input.Name, PublicKeys: input.PublicKeys}
		for _, group := range input.Groups {
			g, ok := next.Groups[group]
			if !ok {
				http.Error(w, "unknown group", 403)
				return
			}
			g.Operators = append(g.Operators[:len(g.Operators):len(g.Operators)], key)
			next.Groups[group] = g
		}
	} else if r.Method == "DELETE" {
		delete(next.Groups, key)
	} else {
		next.Groups[key] = groupConfig{Name: input.Name, AllowTemporary: input.AllowTemporary, Replay: input.Replay, Nodes: input.Nodes, Operators: input.Operators}
	}
	if s.applyPolicy(w, r, next) {
		sendJSON(w, map[string]string{"id": key})
	}
}

func (s *server) renameTemporary(w http.ResponseWriter, r *http.Request) {
	var input struct{ Name string }
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1024))
	if r.Header.Get("Content-Type") != "application/json" || err != nil || cast.UnmarshalJSON(body, &input) != nil || !validName(input.Name) {
		http.Error(w, "invalid name", 400)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	key := r.PathValue("alias")
	n := s.temporary[key]
	if n == nil || !scopeOf(r).permits(n.group) {
		http.NotFound(w, r)
		return
	}
	n.Name = input.Name
	s.audit.Info("temporary renamed", "node", key, "name", input.Name, "administrator", r.Header.Get("X-Jump-Actor"))
	w.WriteHeader(204)
}
