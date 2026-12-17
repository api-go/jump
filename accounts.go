package main

import (
	"context"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/api-go/cast"
	"github.com/api-go/file"
	"golang.org/x/crypto/bcrypt"
)

type webAccount struct {
	ID     string
	Hash   string
	Groups []string
}

type scopeKey struct{}
type groupScope map[string]bool

func scopeOf(r *http.Request) groupScope {
	scope, _ := r.Context().Value(scopeKey{}).(groupScope)
	return scope
}
func (scope groupScope) permits(group string) bool { return scope == nil || scope[group] }

func sendJSON(w http.ResponseWriter, value any) {
	data, err := cast.ToJSONBytes(value)
	if err != nil {
		http.Error(w, "encoding failed", 500)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(data)
}

func (s *server) loadAccounts() error {
	cfg := s.config.Load()
	s.accounts = map[string]webAccount{cfg.AdminUser: {ID: newID(), Hash: cfg.AdminPasswordHash}}
	path := cfg.PolicyPath + ".accounts"
	if !file.Exists(path) {
		data, err := cast.ToJSONBytes(s.accounts)
		if err != nil {
			return err
		}
		return persistPolicy(path, data)
	}
	raw, err := file.ReadBytes(path)
	if err != nil {
		return err
	}
	var accounts map[string]webAccount
	if err = cast.UnmarshalJSON(raw, &accounts); err != nil {
		return err
	}
	if _, err = bcrypt.Cost([]byte(accounts[cfg.AdminUser].Hash)); err != nil {
		return err
	}
	s.accounts = accounts
	return nil
}

func (s *server) login(w http.ResponseWriter, r *http.Request, mux *http.ServeMux) {
	user, password, ok := r.BasicAuth()
	s.mu.Lock()
	account, found := s.accounts[user]
	s.mu.Unlock()
	if !ok || !found || bcrypt.CompareHashAndPassword([]byte(account.Hash), []byte(password)) != nil {
		w.Header().Set("WWW-Authenticate", `Basic realm="jump", charset="UTF-8"`)
		http.Error(w, "authentication required", 401)
		return
	}
	if user != s.config.Load().AdminUser {
		_, pattern := mux.Handler(r)
		switch pattern {
		case "POST /api/operators", "PUT /api/temporary/{alias}", "GET /{$}", "GET /ui/", "GET /admin.js", "GET /api/me", "PUT /api/password", "GET /api/policy", "PUT /api/policy", "GET /api/activity", "GET /api/groups", "PUT /api/groups", "GET /api/register-command", "DELETE /api/temporary/{alias}":
		default:
			http.Error(w, "administrator required", 403)
			return
		}
		scope := groupScope{}
		for _, g := range account.Groups {
			scope[g] = true
		}
		r = r.WithContext(context.WithValue(r.Context(), scopeKey{}, scope))
	}
	r.Header.Set("X-Jump-Actor", user)
	r.Header.Set("X-Jump-Account", account.ID)
	mux.ServeHTTP(w, r)
}

func (s *server) manageAccounts(w http.ResponseWriter, r *http.Request) {
	actor := r.Header.Get("X-Jump-Actor")
	cfg := s.config.Load()
	self := r.URL.Path == "/api/password"
	name := r.PathValue("name")
	var input struct {
		Name     string
		Password string
		Groups   []string
	}
	var hash []byte
	if r.Method != "GET" {
		if r.Header.Get("X-Jump-Request") != "accounts" {
			http.Error(w, "request header required", 400)
			return
		}
		if self {
			name = actor
		}
		if r.Method != "DELETE" {
			raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 65536))
			if err != nil || cast.UnmarshalJSON(raw, &input) != nil {
				http.Error(w, "invalid account", 400)
				return
			}
			if self || input.Password != "" {
				if len(input.Password) < 10 || len(input.Password) > 72 {
					http.Error(w, "password must be 10 to 72 bytes", 400)
					return
				}
				hash, err = bcrypt.GenerateFromPassword([]byte(input.Password), bcrypt.DefaultCost)
				if err != nil {
					http.Error(w, "password rejected", 400)
					return
				}
			}
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if r.Method == "GET" {
		list := map[string]any{}
		for user, a := range s.accounts {
			if user != cfg.AdminUser {
				list[a.ID] = map[string]any{"name": user, "groups": a.Groups}
			}
		}
		sendJSON(w, list)
		return
	}
	if !self {
		if r.Method == "POST" {
			name = input.Name
			if !accountPattern.MatchString(name) || name == "__proto__" {
				http.Error(w, "invalid subaccount", 400)
				return
			}
			if _, ok := s.accounts[name]; ok {
				http.Error(w, "account exists", 409)
				return
			}
		} else {
			key := name
			name = ""
			for user, a := range s.accounts {
				if a.ID == key && user != cfg.AdminUser {
					name = user
				}
			}
			if name == "" {
				http.NotFound(w, r)
				return
			}
		}
	}
	next := maps.Clone(s.accounts)
	account, exists := next[name]
	if !exists {
		account.ID = newID()
	}
	if r.Method == "DELETE" {
		if !exists {
			http.NotFound(w, r)
			return
		}
		delete(next, name)
	} else {
		if self {
			_, password, _ := r.BasicAuth()
			if !exists || account.ID != r.Header.Get("X-Jump-Account") || bcrypt.CompareHashAndPassword([]byte(account.Hash), []byte(password)) != nil {
				http.Error(w, "authentication changed", 403)
				return
			}
		} else {
			for _, g := range input.Groups {
				if _, ok := s.config.Load().Groups[g]; !ok {
					http.Error(w, "unknown group", 400)
					return
				}
			}
			account.Groups = input.Groups
		}
		if hash != nil {
			account.Hash = string(hash)
		}
		if account.Hash == "" {
			http.Error(w, "password required", 400)
			return
		}
		next[name] = account
	}
	data, err := cast.ToJSONBytes(next)
	if err != nil || persistPolicy(cfg.PolicyPath+".accounts", data) != nil {
		http.Error(w, "account storage unavailable", 500)
		return
	}
	s.accounts = next
	s.audit.Info("account changed", "administrator", actor, "account", name, "accountID", account.ID, "method", r.Method, "groups", account.Groups, "passwordChanged", hash != nil)
	w.WriteHeader(204)
}

func (scope groupScope) view(p policy) policy {
	if scope == nil {
		return p
	}
	result := policy{map[string]nodeConfig{}, map[string]operatorConfig{}, map[string]groupConfig{}}
	for name, g := range p.Groups {
		if !scope[name] {
			continue
		}
		result.Groups[name] = g
		for _, id := range g.Nodes {
			result.Nodes[id] = p.Nodes[id]
		}
		for _, id := range g.Operators {
			result.Operators[id] = p.Operators[id]
		}
	}
	return result
}

// Delegates may assign only visible nodes and manage operators exclusive to their groups.
func (scope groupScope) merge(full, edit policy) (policy, bool) {
	before := scope.view(full)
	if !maps.Equal(before.Nodes, edit.Nodes) || len(before.Groups) != len(edit.Groups) {
		return policy{}, false
	}
	next := policy{full.Nodes, maps.Clone(full.Operators), maps.Clone(full.Groups)}
	if next.Operators == nil {
		next.Operators = map[string]operatorConfig{}
	}
	for name, g := range edit.Groups {
		if _, ok := before.Groups[name]; !ok {
			return policy{}, false
		}
		for _, id := range g.Nodes {
			if _, ok := before.Nodes[id]; !ok {
				return policy{}, false
			}
		}
		for _, id := range g.Operators {
			if _, ok := edit.Operators[id]; !ok {
				return policy{}, false
			}
		}
		next.Groups[name] = g
	}
	visible := scope.view(edit)
	for id, op := range edit.Operators {
		old, exists := full.Operators[id]
		_, seen := before.Operators[id]
		if exists && !seen {
			return policy{}, false
		}
		if !exists {
			if _, assigned := visible.Operators[id]; !assigned {
				return policy{}, false
			}
		}
		if !exists || old.Name != op.Name || !slices.Equal(old.PublicKeys, op.PublicKeys) {
			next.Operators[id] = op
		}
	}
	for id := range before.Operators {
		op, keep := edit.Operators[id]
		if keep && op.Name == full.Operators[id].Name && slices.Equal(op.PublicKeys, full.Operators[id].PublicKeys) {
			continue
		}
		for g, members := range full.Groups {
			if !scope[g] && slices.Contains(members.Operators, id) {
				return policy{}, false
			}
		}
		if !keep {
			delete(next.Operators, id)
		}
	}
	return next, true
}

func (s *server) command(w http.ResponseWriter, r *http.Request) {
	host := r.Host
	if s.config.Load().AdminDiscoveryIP != "" && r.Header.Get("X-Host") != "" {
		host = r.Header.Get("X-Host")
	}
	if !installerHost.MatchString(host) {
		http.Error(w, "invalid host", 400)
		return
	}
	prefix := ""
	if strings.HasPrefix(r.RequestURI, "/admin-inner/") {
		prefix = "/admin-inner"
	}
	command := "curl -fsSL https://" + host + prefix + "/register.sh | sh"
	if r.URL.Query().Has("groupId") {
		group := r.URL.Query().Get("groupId")
		if group == "" || !scopeOf(r).permits(group) || !s.config.Load().Groups[group].AllowTemporary {
			http.Error(w, "temporary enrollment disabled", 403)
			return
		}
		command += " -s -- '" + strings.ReplaceAll(group, "'", "'\\''") + "'"
	}
	sendJSON(w, map[string]string{"command": command})
}
