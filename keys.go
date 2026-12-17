package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/api-go/cast"
	"github.com/api-go/file"
)

type keyInfo struct {
	ID      string
	Name    string
	Scopes  []string
	Expires int64
}
type keyStore map[string]keyInfo

func loadKeys(path string) (keyStore, error) {
	if path == "" {
		return nil, fmt.Errorf("configure apiKeysPath first")
	}
	if !file.Exists(path) {
		return keyStore{}, nil
	}
	data, err := file.ReadBytes(path)
	if err != nil {
		return nil, err
	}
	if bytes.Equal(bytes.TrimSpace(data), []byte("{}")) {
		return keyStore{}, nil
	}
	keys, err := cast.FromJSON[keyStore](data)
	if err != nil || keys == nil {
		return nil, fmt.Errorf("invalid key store")
	}
	return keys, nil
}

func (s *server) authorizeAPI(req *http.Request) bool {
	scope := ""
	switch req.Method + " " + req.URL.Path {
	case "GET /api/groups", "GET /api/register-command", "GET /api/activity", "GET /api/policy":
		scope = "read"
	case "GET /api/audit":
		scope = "audit"
	case "POST /api/operators", "POST /api/groups", "PUT /api/groups", "DELETE /api/groups", "PUT /api/policy":
		scope = "write"
	default:
		if req.URL.Path == "/api/keys" || req.URL.Path == "/api/accounts" || strings.HasPrefix(req.URL.Path, "/api/keys/") || strings.HasPrefix(req.URL.Path, "/api/accounts/") {
			scope = "admin"
		} else if (req.Method == "DELETE" || req.Method == "PUT") && strings.HasPrefix(req.URL.Path, "/api/temporary/") {
			scope = "write"
		} else if req.Method == "POST" && strings.HasPrefix(req.URL.Path, "/api/invitations/") {
			scope = "invite"
		}
	}
	if scope == "" {
		return false
	}
	keys, err := loadKeys(s.config.Load().APIKeysPath)
	if err != nil {
		return false
	}
	token := strings.TrimPrefix(req.Header.Get("Authorization"), "Bearer ")
	info, ok := keys[fmt.Sprintf("%x", sha256.Sum256([]byte(token)))]
	if !ok || (info.Expires != 0 && info.Expires <= time.Now().Unix()) || !slices.Contains(info.Scopes, scope) {
		return false
	}
	req.Header.Set("X-Jump-Actor", "api/"+info.ID)
	s.audit.Info("API request", "keyID", info.ID, "scope", scope, "path", req.URL.Path)
	return true
}

func (s *server) manageKeys(w http.ResponseWriter, req *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg := s.config.Load()
	keys, err := loadKeys(cfg.APIKeysPath)
	if err != nil {
		http.Error(w, "API key storage unavailable", 503)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if req.Method == "GET" {
		list := make([]keyInfo, 0, len(keys))
		for _, info := range keys {
			list = append(list, info)
		}
		payload, _ := cast.ToJSONBytes(list)
		w.Write(payload)
		return
	}
	if req.Header.Get("X-Jump-Request") != "keys" {
		http.Error(w, "request header required", 400)
		return
	}
	var id, token string
	if req.Method == "POST" {
		body, err := io.ReadAll(http.MaxBytesReader(w, req.Body, 4096))
		var info keyInfo

		if err != nil || cast.UnmarshalJSON(body, &info) != nil || strings.TrimSpace(info.Name) == "" || len(info.Name) > 100 || len(info.Scopes) == 0 {
			http.Error(w, "invalid name or scopes", 400)
			return
		}
		for _, scope := range info.Scopes {
			if !slices.Contains([]string{"read", "audit", "write", "invite", "admin"}, scope) {
				http.Error(w, "invalid scope", 400)
				return
			}
		}
		info.Expires = 0
		token = "jump_" + rand.Text()
		digest := fmt.Sprintf("%x", sha256.Sum256([]byte(token)))
		id = newID()
		info.ID = id
		keys[digest] = info
	} else {
		for digest, info := range keys {
			if info.ID == req.PathValue("id") {
				id = info.ID
				delete(keys, digest)
				break
			}
		}
		if id == "" {
			http.NotFound(w, req)
			return
		}
	}
	data, err := cast.ToJSONBytes(keys)
	if err != nil || persistPolicy(cfg.APIKeysPath, data) != nil {
		http.Error(w, "key write failed", 500)
		return
	}
	s.audit.Info("API key changed", "administrator", req.Header.Get("X-Jump-Actor"), "method", req.Method, "keyID", id)
	response, _ := cast.ToJSONBytes(map[string]string{"id": id, "token": token})
	w.Write(response)
}
