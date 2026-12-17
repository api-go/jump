package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/api-go/cast"
	"golang.org/x/crypto/ssh"
)

type invitation struct {
	alias      string
	expires    time.Time
	registered *nodeConfig
}

var installerHost = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.-]*(:[0-9]{1,5})?$`)
var accountPattern = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_.-]{0,63}$`)

func (s *server) invite(w http.ResponseWriter, req *http.Request) {
	if req.Header.Get("X-Jump-Request") != "enroll" {
		http.Error(w, "request header required", 400)
		return
	}
	alias := req.PathValue("alias")
	if !aliasPattern.MatchString(alias) {
		http.Error(w, "invalid node alias", 400)
		return
	}
	var random [32]byte
	if _, err := rand.Read(random[:]); err != nil {
		http.Error(w, "could not issue invitation", 500)
		return
	}
	token := hex.EncodeToString(random[:])
	digest := sha256.Sum256([]byte(token))
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.config.Load().aliases[alias]; exists {
		http.Error(w, "node already exists", 409)
		return
	}
	for key, invitation := range s.invitations {
		if now.After(invitation.expires) || invitation.alias == alias {
			delete(s.invitations, key)
		}
	}
	if len(s.invitations) >= 256 {
		http.Error(w, "too many active invitations", 429)
		return
	}
	s.invitations[digest] = invitation{alias: alias, expires: now.Add(15 * time.Minute)}
	s.audit.Info("node invitation issued", "node", alias, "administrator", req.Header.Get("X-Jump-Actor"))
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	fmt.Fprintln(w, token)
}

func (s *server) enroll(w http.ResponseWriter, req *http.Request) {
	authorization := req.Header.Get("Authorization")
	auto := authorization == ""
	if !auto && (!strings.HasPrefix(authorization, "Bearer ") || len(authorization) != 71) {
		http.Error(w, "invitation required", 401)
		return
	}
	req.Body = http.MaxBytesReader(w, req.Body, 8192)
	if err := req.ParseForm(); err != nil {
		http.Error(w, "invalid registration", 400)
		return
	}
	account := req.PostForm.Get("account")
	nodeKey, keyErr := parsePublicKey(req.PostForm.Get("registrationKey"))
	hostKey, hostErr := parsePublicKey(req.PostForm.Get("hostKey"))
	if !accountPattern.MatchString(account) || account == "root" || keyErr != nil || hostErr != nil {
		http.Error(w, "a non-root account and two valid OpenSSH public keys are required", 400)
		return
	}
	digest := sha256.Sum256([]byte(strings.TrimPrefix(authorization, "Bearer ")))
	s.mu.Lock()
	defer s.mu.Unlock()
	invitation, exists := s.invitations[digest]
	if req.PostForm.Has("groupId") {
		if !auto || req.PostForm.Has("alias") || len(req.PostForm["groupId"]) != 1 {
			http.Error(w, "expected only groupId for temporary registration", 400)
			return
		}
	} else if auto {
		invitation.alias = req.PostForm.Get("alias")
		if !aliasPattern.MatchString(invitation.alias) {
			http.Error(w, "invalid hostname", 400)
			return
		}
		if existing, ok := s.config.Load().Nodes[s.config.Load().nodeKeys[ssh.FingerprintSHA256(nodeKey)]]; ok {
			invitation.registered = &existing
		}
	} else if !exists || time.Now().After(invitation.expires) {
		delete(s.invitations, digest)
		http.Error(w, "invitation invalid or expired", 401)
		return
	}
	cfg := s.config.Load()
	_, sshPort, _ := net.SplitHostPort(cfg.Listen)
	node := nodeConfig{Name: invitation.alias, Account: account, RegistrationKey: publicText(nodeKey), HostKey: publicText(hostKey), ForwardPort: 44001}
	if req.PostForm.Has("groupId") {
		invitation.alias = s.enrollTemporary(w, req.PostForm.Get("groupId"), node, nodeKey, hostKey)
		if invitation.alias == "" {
			return
		}
	} else if invitation.registered == nil {
		if s.temporary[invitation.alias] != nil || s.keyInUse(cfg, ssh.FingerprintSHA256(nodeKey)) {
			http.Error(w, "node identity conflict", 409)
			return
		}
		if _, exists := cfg.aliases[invitation.alias]; exists {
			http.Error(w, "node already exists", 409)
			return
		}
		rules := cfg.policy
		rules.Nodes = make(map[string]nodeConfig, len(cfg.Nodes)+1)
		for alias, existing := range cfg.Nodes {
			rules.Nodes[alias] = existing
		}
		nodeID := newID()
		rules.Nodes[nodeID] = node
		next, err := compilePolicy(cfg, rules)
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		encoded, err := cast.ToJSON(rules)
		if err != nil || persistPolicy(cfg.PolicyPath, []byte(encoded+"\n")) != nil {
			http.Error(w, "could not persist registration", 500)
			return
		}
		s.config.Store(next)
		invitation.registered = &node
		if !auto {
			s.invitations[digest] = invitation
		}
		s.audit.Info("node enrolled", "nodeID", nodeID, "node", invitation.alias, "account", account, "registrationKey", ssh.FingerprintSHA256(nodeKey))
	} else {
		node.Name = invitation.registered.Name
		if *invitation.registered != node || cfg.Nodes[cfg.nodeKeys[ssh.FingerprintSHA256(nodeKey)]] != node {
			http.Error(w, "node identity conflict", 409)
			return
		}
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	fmt.Fprintf(w, "%s\n%s\n%d\n%s\n%s\n", invitation.alias, sshPort, node.ForwardPort,
		publicText(cfg.hostSigner.PublicKey()), publicText(cfg.targetSigner.PublicKey()))
}

func publicText(key ssh.PublicKey) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
}
