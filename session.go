package main

import (
	"fmt"
	"io"
	"sync"
	"sync/atomic"

	"golang.org/x/crypto/ssh"
)

var errUnauthorized = fmt.Errorf("access denied")

func (s *server) session(connection *ssh.ServerConn, pending ssh.NewChannel) {
	alias := connection.Permissions.Extensions["nodeID"]
	audit := s.audit.With("node", connection.User(), "nodeID", alias, "operatorID", connection.Permissions.Extensions["identity"], "operator", s.config.Load().Operators[connection.Permissions.Extensions["identity"]].Name,
		"source", connection.RemoteAddr().String(), "key", connection.Permissions.Extensions["key"], "connection", fmt.Sprintf("%x", connection.SessionID()))
	if connection.Permissions.Extensions["temporary"] == "true" {
		audit = audit.With("temporary", true)
	}
	client, err := s.connect(alias, connection.Permissions.Extensions["identity"], connection.Permissions.Extensions["key"])
	if err == errUnauthorized {
		audit.Info("session rejected")
		pending.Reject(ssh.Prohibited, "access denied")
		return
	}

	if err != nil {
		audit.Info("target connection failed", "error", err)
		pending.Reject(ssh.ConnectionFailed, "target connection failed")
		return
	}
	defer client.Close()
	target, targetRequests, err := client.OpenChannel("session", nil)
	if err != nil {
		pending.Reject(ssh.ConnectionFailed, "target session failed")
		return
	}
	defer target.Close()
	caller, callerRequests, err := pending.Accept()
	if err != nil {
		return
	}
	defer caller.Close()
	defer s.trackSession(alias, connection.Permissions.Extensions["identity"])()
	audit.Info("session opened")
	defer audit.Info("session closed")

	var files atomic.Bool
	outgoing := newSFTPAudit(audit)
	shell := newShellAudit(audit)
	if dir, ok := s.recording(alias, connection.Permissions.Extensions["identity"]); ok {
		shell.dir = dir
		shell.client = client
	}
	ready := make(chan struct{})
	markReady := sync.OnceFunc(func() { close(ready) })
	go func() {
		defer target.CloseWrite()
		defer target.Close()
		defer markReady()
		started, pty := false, false
		for req := range callerRequests {
			supported := false
			switch req.Type {
			case "pty-req", "window-change":
				shell.resize(req.Type, req.Payload)
				supported = true
			case "signal":
				supported = true
			case "shell":
				supported = !started && len(req.Payload) == 0 && shell.start()
			case "exec":
				var payload struct{ Command string }
				supported = !started && ssh.Unmarshal(req.Payload, &payload) == nil
				if supported {
					id := newID()
					audit.Info("command requested", "command", payload.Command, "input", "exec", "commandID", id)
					if pty && shell.dir != "" {
						shell.startProgram(payload.Command, id)
					}
				}
			case "subsystem":
				var payload struct{ Name string }
				supported = !started && ssh.Unmarshal(req.Payload, &payload) == nil && payload.Name == "sftp"
			}
			accepted := false
			if supported {
				if req.Type == "subsystem" {
					files.Store(true)
				}
				accepted, err = target.SendRequest(req.Type, req.WantReply, req.Payload)
				accepted = err == nil && (!req.WantReply || accepted)
				if req.Type == "pty-req" && accepted {
					pty = true
				}
				if req.Type == "subsystem" && !accepted {
					files.Store(false)
				}
				if accepted && (req.Type == "shell" || req.Type == "exec" || req.Type == "subsystem") {
					started = true
					markReady()
				}
			}
			if req.WantReply {
				req.Reply(accepted, nil)
			}
		}
	}()
	requestsDone := make(chan struct{})
	go func() {
		defer close(requestsDone)
		for req := range targetRequests {
			if req.Type == "exit-status" || req.Type == "exit-signal" {
				var status struct{ Code uint32 }
				if req.Type == "exit-status" && ssh.Unmarshal(req.Payload, &status) == nil {
					audit.Info("session exit", "status", status.Code)
				}
				caller.SendRequest(req.Type, false, req.Payload)
			}
			if req.WantReply {
				req.Reply(false, nil)
			}
		}
	}()
	go func() {
		defer target.CloseWrite()
		<-ready
		io.Copy(target, &observedReader{reader: caller, observe: func(data []byte) {
			if files.Load() {
				outgoing.observe(false, data)
			} else {
				shell.observe(data)
			}
		}})
	}()
	var outputs sync.WaitGroup
	outputs.Add(2)
	go func() {
		defer outputs.Done()
		io.Copy(caller, &observedReader{reader: target, observe: func(data []byte) {
			if files.Load() {
				outgoing.observe(true, data)
			} else {
				shell.output(data)
			}
		}})
	}()
	go func() { defer outputs.Done(); io.Copy(caller.Stderr(), target.Stderr()) }()
	outputs.Wait()
	<-requestsDone
	shell.finish()
	outgoing.finish()
}

type observedReader struct {
	reader  io.Reader
	observe func([]byte)
}

func (r *observedReader) Read(buffer []byte) (int, error) {
	count, err := r.reader.Read(buffer)
	if count > 0 {
		r.observe(buffer[:count])
	}
	return count, err
}
