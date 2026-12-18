package main

import (
	"net/http"
	"slices"
	"time"

	"golang.org/x/crypto/ssh"
)

const temporaryLifetime = 10 * time.Minute

// Temporary registrations never enter the durable policy or its ETag.
// All accesses are serialized by server.mu.
type temporaryNode struct {
	nodeConfig
	sessions    int
	scheduled   bool
	group       string
	fingerprint string
	host        ssh.PublicKey
	expires     time.Time
}

func (s *server) enrollTemporary(w http.ResponseWriter, group string, node nodeConfig, key, host ssh.PublicKey) string {
	cfg := s.config.Load()
	if group == "" || !cfg.Groups[group].AllowTemporary {
		http.Error(w, "temporary enrollment disabled", 403)
		return ""
	}
	if len(s.temporary) >= 10000 {
		http.Error(w, "temporary capacity reached", 429)
		return ""
	}
	fp := ssh.FingerprintSHA256(key)
	if s.keyInUse(cfg, fp) {
		http.Error(w, "registration key already in use", 409)
		return ""
	}
	for {
		alias := newID()
		if _, ok := cfg.Nodes[alias]; ok || cfg.aliases[alias] != "" || s.temporary[alias] != nil {
			continue
		}
		s.temporary[alias] = &temporaryNode{nodeConfig: node, group: group, fingerprint: fp, host: host}
		s.armExpiry(alias)
		s.audit.Info("temporary enrolled", "node", alias, "group", group, "account", node.Account, "registrationKey", fp)
		return alias
	}
}

func (s *server) keyInUse(cfg *runtimeConfig, fp string) bool {
	if cfg.nodeKeys[fp] != "" || cfg.operatorKeys[fp] != "" {
		return true
	}
	for _, n := range s.temporary {
		if n.fingerprint == fp {
			return true
		}
	}
	return false
}

func (s *server) armExpiry(alias string) {
	n := s.temporary[alias]
	if n == nil {
		return
	}
	n.expires = time.Now().Add(temporaryLifetime)
	if n.scheduled {
		return
	}
	n.scheduled = true
	var check func()
	check = func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.temporary[alias] != n || n.sessions > 0 {
			n.scheduled = false
			return
		}
		if remaining := time.Until(n.expires); remaining > 0 {
			s.clock.AfterFunc(remaining+100*time.Millisecond, check)
			return
		}
		s.dropTemporary(alias, "temporary expired", "")
	}
	s.clock.AfterFunc(temporaryLifetime, check)
}

// Call with s.mu held. Readers wait on a shared channel, never under the lock.
func (s *server) notifyTunnels() {
	if s.tunnelChanged != nil {
		close(s.tunnelChanged)
	}
	s.tunnelChanged = make(chan struct{})
	s.tunnelVersion = newID()
}

func (s *server) dropTemporary(alias, event, actor string) {
	n := s.temporary[alias]
	delete(s.temporary, alias)
	if c := s.online[alias]; c != nil {
		delete(s.online, alias)
		s.notifyTunnels()
		c.Close()
	}
	s.audit.Info(event, "node", alias, "group", n.group, "administrator", actor)
}

func (s *server) revokeTemporary(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Jump-Request") != "revoke" {
		http.Error(w, "request header required", 400)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	alias := r.PathValue("alias")
	if n := s.temporary[alias]; n == nil || !scopeOf(r).permits(n.group) {
		http.NotFound(w, r)
		return
	}
	s.dropTemporary(alias, "temporary revoked", r.Header.Get("X-Jump-Actor"))
	w.WriteHeader(204)
}

// Only a confirmed reverse forward can serve operators. Registration
// authentication happens before the forward exists and checks just the lease.
func (n *temporaryNode) valid() bool {
	return n.expires.IsZero() || time.Now().Before(n.expires)
}

func (s *server) temporaryOnline(alias string, n *temporaryNode) bool {
	return s.online[alias] != nil && n.valid()
}

func (s *server) allowed(cfg *runtimeConfig, alias, operator string) bool {
	if operator == "" {
		return false
	}
	if n := s.temporary[alias]; n != nil {
		return s.temporaryOnline(alias, n) && slices.Contains(cfg.Groups[n.group].Operators, operator)
	}
	return cfg.allowed[alias][operator]
}

func (s *server) matchesNode(cfg *runtimeConfig, alias, fp string) bool {
	if n := s.temporary[alias]; n != nil {
		return n.fingerprint == fp && n.valid()
	}
	return alias != "" && cfg.nodeKeys[fp] == alias
}

// Count accepted SSH session channels, including multiplexed exec and SCP.
func (s *server) trackSession(alias, operator string) func() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active == nil {
		s.active = make(map[string]map[string]int)
	}
	if s.active[alias] == nil {
		s.active[alias] = make(map[string]int)
	}
	s.active[alias][operator]++
	n := s.temporary[alias]
	if n != nil {
		n.sessions++
		n.expires = time.Time{}
	}
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		users := s.active[alias]
		users[operator]--
		if users[operator] == 0 {
			delete(users, operator)
		}
		if len(users) == 0 {
			delete(s.active, alias)
		}
		if n == nil {
			return
		}
		n.sessions--
		if n.sessions == 0 && s.temporary[alias] == n {
			s.armExpiry(alias)
		}
	}
}
