package main

type Policy = policy
type Group = groupConfig
type Operator = operatorConfig
type Scope = groupScope

var Migrate = migrate

func (s groupScope) View(p policy) policy      { return s.view(p) }
func (s groupScope) Merge(p, edit policy) bool { _, ok := s.merge(p, edit); return ok }
