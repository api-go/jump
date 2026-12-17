package main

import (
	"io"
	"log/slog"
)

type Policy = policy
type Group = groupConfig
type Operator = operatorConfig
type Scope = groupScope

var Migrate = migrate

func (s groupScope) View(p policy) policy      { return s.view(p) }
func (s groupScope) Merge(p, edit policy) bool { _, ok := s.merge(p, edit); return ok }

func TerminalFixture(w io.Writer) (func([]byte), func([]byte), func()) {
	a := newShellAudit(slog.New(slog.NewJSONHandler(w, nil)))
	a.start()
	return a.observe, a.output, a.finish
}
