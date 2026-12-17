package main

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/api-go/cast"
	"github.com/api-go/id"
)

func newID() string { return id.DefaultIDMaker.Get(12) }

var validID = regexp.MustCompile("^[a-zA-Z0-9]{12}$")

func validName(name string) bool {
	return name != "" && len(name) <= 128 && name == strings.TrimSpace(name) && !strings.ContainsAny(name, "\r\n\x00")
}

// Migrate the pre-release name-indexed format exactly once.
func migrate(p policy) (policy, bool, error) {
	legacy := false
	for _, n := range p.Nodes {
		legacy = legacy || n.Name == ""
	}
	for _, n := range p.Operators {
		legacy = legacy || n.Name == ""
	}
	for _, n := range p.Groups {
		legacy = legacy || n.Name == ""
	}
	if !legacy {
		return p, false, nil
	}
	out := policy{map[string]nodeConfig{}, map[string]operatorConfig{}, map[string]groupConfig{}}
	nodes, people := map[string]string{}, map[string]string{}
	for name, n := range p.Nodes {
		if n.Name != "" {
			return p, false, fmt.Errorf("mixed policy formats")
		}
		n.Name = name
		nodes[name] = newID()
		out.Nodes[nodes[name]] = n
	}
	for name, n := range p.Operators {
		if n.Name != "" {
			return p, false, fmt.Errorf("mixed policy formats")
		}
		n.Name = name
		people[name] = newID()
		out.Operators[people[name]] = n
	}
	for name, g := range p.Groups {
		if g.Name != "" {
			return p, false, fmt.Errorf("mixed policy formats")
		}
		g.Name = name
		for i, key := range g.Nodes {
			g.Nodes[i] = nodes[key]
		}
		for i, key := range g.Operators {
			g.Operators[i] = people[key]
		}
		out.Groups[newID()] = g
	}
	return out, true, nil
}

func savePolicy(path string, p policy) error {
	data, err := cast.ToJSONBytes(p)
	if err != nil {
		return err
	}
	return persistPolicy(path, data)
}

func (s *server) nodeName(key string) string {
	if n, ok := s.config.Load().Nodes[key]; ok {
		return n.Name
	}
	return key
}
