package main_test

import (
	jump "github.com/api-go/jump"
	"testing"
)

func fixture() jump.Policy {
	return jump.Policy{
		Operators: map[string]jump.Operator{"alice": {PublicKeys: []string{"key"}}},
		Groups:    map[string]jump.Group{"support": {Operators: []string{"alice"}}, "other": {Operators: []string{"alice"}}},
	}
}

func TestStableReferences(t *testing.T) {
	p, changed, err := jump.Migrate(fixture())
	if !changed || err != nil {
		t.Fatal("migration", err)
	}
	for key, g := range p.Groups {
		if len(key) != 12 || len(g.Operators[0]) != 12 || p.Operators[g.Operators[0]].Name != "alice" {
			t.Fatal("invalid association")
		}
		g.Name = "new-" + key
		p.Groups[key] = g
	}
	if _, changed, err = jump.Migrate(p); err != nil || changed {
		t.Fatal("unexpected second migration")
	}
}

func TestSharedOperatorIsolation(t *testing.T) {
	p := fixture()
	scope := jump.Scope{"support": true}
	view := scope.View(p)
	if len(view.Groups) != 1 || !scope.Merge(p, view) {
		t.Fatal("delegated read/write")
	}
	view.Operators["alice"] = jump.Operator{PublicKeys: []string{"other"}}
	if scope.Merge(p, view) {
		t.Fatal("modified a shared key")
	}
	delete(view.Operators, "alice")
	if scope.Merge(p, view) {
		t.Fatal("removed a shared operator")
	}
}

func BenchmarkDelegatedView(b *testing.B) {
	p := fixture()
	scope := jump.Scope{"support": true}
	for b.Loop() {
		scope.View(p)
	}
}
