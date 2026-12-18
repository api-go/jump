package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"embed"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/api-go/cast"
	"github.com/api-go/discover"
	"github.com/api-go/file"
	"golang.org/x/crypto/bcrypt"
)

//go:embed web/*
var adminAssets embed.FS

func (s *server) startAdmin(ctx context.Context) error {
	cfg := s.config.Load()
	if cfg.AdminListen == "" {
		return nil
	}
	host, _, err := net.SplitHostPort(cfg.AdminListen)
	discoverEnabled := cfg.AdminDiscoveryRegistry != ""
	tlsEnabled := cfg.AdminTLSCert != "" && cfg.AdminTLSKey != ""
	if err != nil || net.ParseIP(host) == nil || (!net.ParseIP(host).IsLoopback() && !tlsEnabled && !discoverEnabled) ||
		(cfg.AdminTLSCert == "") != (cfg.AdminTLSKey == "") {
		return fmt.Errorf("admin requires an explicit IP and TLS for non-loopback listeners")
	}
	if discoverEnabled && (net.ParseIP(cfg.AdminDiscoveryIP) == nil || len(cfg.AdminProxyIPs) == 0 || tlsEnabled) {
		return fmt.Errorf("discovered admin requires a registration IP, explicit gateway peers, and HTTP")
	}
	var adminTLS tls.Certificate
	if tlsEnabled {
		adminTLS, err = tls.LoadX509KeyPair(cfg.AdminTLSCert, cfg.AdminTLSKey)
		if err != nil {
			return fmt.Errorf("load admin TLS: %w", err)
		}
	}
	if _, err := bcrypt.Cost([]byte(cfg.AdminPasswordHash)); err != nil || cfg.AdminUser == "" || cfg.UIPath == "" {
		return fmt.Errorf("admin requires adminUser, a bcrypt adminPasswordHash and uiPath")
	}
	if err := s.loadAccounts(); err != nil {
		return fmt.Errorf("account storage: %w", err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/me", func(w http.ResponseWriter, r *http.Request) {
		sendJSON(w, map[string]any{"name": r.Header.Get("X-Jump-Actor"), "id": r.Header.Get("X-Jump-Account"), "admin": scopeOf(r) == nil})
	})
	for _, route := range []string{"GET /api/accounts", "POST /api/accounts", "PUT /api/accounts/{name}", "DELETE /api/accounts/{name}", "PUT /api/password"} {
		mux.HandleFunc(route, s.manageAccounts)
	}
	for _, route := range []string{"GET /api/groups", "POST /api/groups", "PUT /api/groups", "DELETE /api/groups", "POST /api/operators"} {
		mux.HandleFunc(route, s.resources)
	}
	mux.HandleFunc("GET /api/register-command", s.command)
	mux.HandleFunc("PUT /api/temporary/{alias}", s.renameTemporary)
	mux.Handle("GET /ui/", http.StripPrefix("/ui/", http.FileServer(http.Dir(cfg.UIPath))))
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, req *http.Request) {
		http.ServeFileFS(w, req, adminAssets, "web/index.html")
	})
	mux.HandleFunc("GET /admin.js", func(w http.ResponseWriter, req *http.Request) {
		http.ServeFileFS(w, req, adminAssets, "web/admin.js")
	})
	mux.HandleFunc("POST /api/invitations/{alias}", s.invite)
	mux.HandleFunc("DELETE /api/temporary/{alias}", s.revokeTemporary)
	mux.HandleFunc("GET /api/policy", s.getPolicy)
	mux.HandleFunc("PUT /api/policy", s.putPolicy)
	mux.HandleFunc("GET /api/audit", s.getAudit)
	mux.HandleFunc("GET /api/media/{kind}/{id}", s.media)
	for _, name := range []string{"asciinema-player.min.js", "asciinema-player.css"} {
		mux.HandleFunc("GET /player/"+name, func(w http.ResponseWriter, r *http.Request) {
			http.ServeFile(w, r, filepath.Join(filepath.Dir(filepath.Dir(filepath.Clean(cfg.UIPath))), "asciinema-player", "dist", "bundle", name))
		})
	}
	mux.HandleFunc("GET /api/activity", s.history)
	mux.HandleFunc("GET /api/keys", s.manageKeys)
	mux.HandleFunc("POST /api/keys", s.manageKeys)
	mux.HandleFunc("PUT /api/keys/{id}", s.manageKeys)
	mux.HandleFunc("POST /api/keys/{id}/reveal", s.manageKeys)
	mux.HandleFunc("DELETE /api/keys/{id}", s.manageKeys)
	routes := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if req.Method == http.MethodGet && (req.URL.Path == "/register.sh" || req.URL.Path == "/install.sh") {
			script, _ := adminAssets.ReadFile("web/register.sh")
			w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
			host := req.Host
			if discoverEnabled && req.Header.Get("X-Host") != "" {
				host = req.Header.Get("X-Host")
			}
			if !installerHost.MatchString(host) {
				http.Error(w, "invalid install host", 400)
				return
			}
			prefix := ""
			if strings.HasPrefix(req.RequestURI, "/admin-inner/") {
				prefix = "/admin-inner"
			}
			source := strings.ReplaceAll(string(script), "__JUMP_HOST__", host)
			io.WriteString(w, strings.ReplaceAll(source, "__JUMP_PREFIX__", prefix))
			return
		}
		if req.Method == http.MethodPost && req.URL.Path == "/api/enroll" && req.URL.RawQuery == "" {
			s.enroll(w, req)
			return
		}
		req.Header.Del("X-Jump-Actor")
		req.Header.Del("X-Jump-Account")
		if strings.HasPrefix(req.Header.Get("Authorization"), "Bearer ") {
			if !s.authorizeAPI(req) {
				http.Error(w, "access denied", 403)
				return
			}
			mux.ServeHTTP(w, req)
			return
		}
		s.login(w, req, mux)
	})
	root := http.NewServeMux()
	root.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok\n")) })
	root.Handle("/admin-inner/", http.StripPrefix("/admin-inner", routes))
	root.Handle("/", routes)
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if discoverEnabled {
			peer, _, _ := net.SplitHostPort(req.RemoteAddr)
			if !slices.Contains(cfg.AdminProxyIPs, peer) {
				http.Error(w, "forbidden", 403)
				return
			}
			if req.URL.Path != "/healthz" && !strings.HasPrefix(req.URL.Path, "/admin-inner/") {
				http.NotFound(w, req)
				return
			}
		}
		root.ServeHTTP(w, req)
	}), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second}
	listener, err := net.Listen("tcp", cfg.AdminListen)
	if err != nil {
		return err
	}
	if tlsEnabled {
		server.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{adminTLS}}
	}
	if discoverEnabled {
		protocols := new(http.Protocols)
		protocols.SetHTTP1(true)
		protocols.SetUnencryptedHTTP2(true)
		server.Protocols = protocols
		discover.Init()
		discover.Config.App = "jump"
		discover.Config.Registry = cfg.AdminDiscoveryRegistry
		_, port, _ := net.SplitHostPort(listener.Addr().String())
		discover.Start(net.JoinHostPort(cfg.AdminDiscoveryIP, port))
	}
	context.AfterFunc(ctx, func() {
		server.Close()
		if discoverEnabled {
			discover.Stop()
		}
	})
	go func() {
		var err error
		if tlsEnabled {
			err = server.ServeTLS(listener, "", "")
		} else {
			err = server.Serve(listener)
		}
		if !errors.Is(err, http.ErrServerClosed) {
			s.audit.Error("admin listener stopped", "error", err)
		}
	}()
	return nil
}

func policyVersion(data []byte) string {
	return fmt.Sprintf("%q", fmt.Sprintf("%x", sha256.Sum256(data)))
}

func (s *server) getPolicy(w http.ResponseWriter, req *http.Request) {
	q := req.URL.Query()
	s.mu.Lock()
	if s.tunnelChanged == nil {
		s.notifyTunnels()
	}
	if q.Get("live") == "1" && q.Get("watch") == s.tunnelVersion {
		changed := s.tunnelChanged
		s.mu.Unlock()
		timeout := make(chan struct{})
		s.clock.AfterFunc(4*time.Second, func() { close(timeout) })
		select {
		case <-req.Context().Done():
			return
		case <-changed:
		case <-timeout:
		}
		s.mu.Lock()
	}
	defer s.mu.Unlock()
	cfg := s.config.Load()
	raw, err := file.ReadBytes(cfg.PolicyPath)
	if err != nil {
		http.Error(w, "policy unavailable", http.StatusInternalServerError)
		return
	}
	scope := scopeOf(req)
	view := scope.view(cfg.policy)
	online := make(map[string]bool, len(s.online))
	for alias := range s.online {
		if _, ok := view.Nodes[alias]; ok {
			online[alias] = true
		}
	}
	w.Header().Set("ETag", policyVersion(raw))
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	temporary := make(map[string]any, len(s.temporary))
	for alias, n := range s.temporary {
		if !scope.permits(n.group) || !s.temporaryOnline(alias, n) {
			continue
		}
		online[alias] = true
		info := map[string]any{"account": n.Account, "groupId": n.group, "name": n.Name, "sessions": n.sessions}
		if !n.expires.IsZero() {
			info["expiresAt"] = n.expires.UTC().Format(time.RFC3339)
		}
		temporary[alias] = info
	}
	active := make(map[string]map[string]int)
	for node, users := range s.active {
		if _, ok := view.Nodes[node]; !ok && temporary[node] == nil {
			continue
		}
		for user, count := range users {
			if _, ok := view.Operators[user]; !ok {
				continue
			}
			if active[node] == nil {
				active[node] = make(map[string]int)
			}
			active[node][user] = count
		}
	}
	w.Header().Set("X-Jump-Tunnels", s.tunnelVersion)
	result := map[string]any{"active": active, "temporary": temporary, "online": online}
	if req.URL.Query().Get("live") != "1" {
		result["policy"] = view
	}
	payload, err := cast.ToJSON(result)
	if err != nil {
		http.Error(w, "policy unavailable", http.StatusInternalServerError)
		return
	}
	w.Write([]byte(payload))
}

func (s *server) putPolicy(w http.ResponseWriter, req *http.Request) {
	if req.Header.Get("Content-Type") != "application/json" || req.Header.Get("If-Match") == "" {
		http.Error(w, "JSON and policy revision required", http.StatusBadRequest)
		return
	}
	payload, err := io.ReadAll(http.MaxBytesReader(w, req.Body, 1<<20))
	if err != nil {
		http.Error(w, "invalid policy body", http.StatusBadRequest)
		return
	}
	var rules policy
	if err := cast.UnmarshalJSON(payload, &rules); err != nil {
		http.Error(w, "invalid policy JSON", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	current := s.config.Load()
	old, err := file.ReadBytes(current.PolicyPath)
	if err != nil || policyVersion(old) != req.Header.Get("If-Match") {
		http.Error(w, "policy changed; reload before editing", http.StatusPreconditionFailed)
		return
	}
	for key := range rules.Groups {
		if _, ok := current.Groups[key]; !ok {
			http.Error(w, "create with POST /api/groups", 400)
			return
		}
	}
	for key := range rules.Operators {
		if _, ok := current.Operators[key]; !ok {
			http.Error(w, "create with POST /api/operators", 400)
			return
		}
	}
	for key := range rules.Nodes {
		if _, ok := current.Nodes[key]; !ok {
			http.Error(w, "enroll nodes first", 400)
			return
		}
	}
	if s.applyPolicy(w, req, rules) {
		w.WriteHeader(204)
	}
}
func (s *server) applyPolicy(w http.ResponseWriter, req *http.Request, rules policy) bool {
	current := s.config.Load()
	if scope := scopeOf(req); scope != nil {
		var ok bool
		rules, ok = scope.merge(current.policy, rules)
		if !ok {
			http.Error(w, "outside delegated groups", 403)
			return false
		}
	}
	next, err := compilePolicy(current, rules)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return false
	}
	for alias, n := range s.temporary {
		if _, exists := rules.Nodes[alias]; exists || next.aliases[alias] != "" || next.nodeKeys[n.fingerprint] != "" || next.operatorKeys[n.fingerprint] != "" {
			http.Error(w, "temporary identity conflict", 409)
			return false
		}
	}
	serialized, err := cast.ToJSON(rules)
	if err != nil {
		http.Error(w, "invalid policy", http.StatusBadRequest)
		return false
	}
	if err := persistPolicy(current.PolicyPath, []byte(serialized+"\n")); err != nil {
		s.audit.Error("policy write failed", "error", err)
		http.Error(w, "could not persist policy", http.StatusInternalServerError)
		return false
	}
	s.config.Store(next)
	for alias, n := range s.temporary {
		if !next.Groups[n.group].AllowTemporary {
			s.dropTemporary(alias, "temporary revoked", req.Header.Get("X-Jump-Actor"))
		}
	}
	for alias, connection := range s.online {
		old := current.Nodes[alias]
		old.Name = next.Nodes[alias].Name
		if old != next.Nodes[alias] {
			delete(s.online, alias)
			connection.Close()
			s.audit.Info("node registration reset", "node", alias)
		}
	}
	// Policy holds public keys only. Both snapshots let an auditor reconstruct changes.
	before, _ := cast.ToJSON(current.policy)
	s.audit.Info("policy changed", "administrator", req.Header.Get("X-Jump-Actor"), "before", before, "after", serialized)
	return true
}

func persistPolicy(path string, data []byte) error {
	temp, err := os.CreateTemp(filepath.Dir(path), ".jump-policy-")
	if err != nil {
		return err
	}
	defer os.Remove(temp.Name())
	defer temp.Close()
	if _, err := temp.Write(data); err != nil {
		return err
	}
	if err := temp.Sync(); err != nil {
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	return file.Move(temp.Name(), path)
}

func (s *server) getAudit(w http.ResponseWriter, req *http.Request) {
	if req.URL.Query().Has("page") {
		s.history(w, req)
		return
	}
	path := s.config.Load().AuditPath
	if path == "" {
		http.Error(w, "auditPath is not configured", http.StatusNotFound)
		return
	}
	log, err := file.Open(path)
	if err != nil {
		http.Error(w, "audit unavailable", http.StatusInternalServerError)
		return
	}
	defer log.Close()
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	info, err := log.Stat()
	if err != nil {
		http.Error(w, "audit unavailable", http.StatusInternalServerError)
		return
	}
	offset := max(0, info.Size()-(256<<10))
	io.Copy(w, io.NewSectionReader(log, offset, info.Size()-offset))
}
