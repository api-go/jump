package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/api-go/timer"
	"golang.org/x/crypto/ssh"
)

const handshakeTimeout = 10 * time.Second

type server struct {
	accounts      map[string]webAccount
	clock         *timer.TimeWheel
	invitations   map[[32]byte]invitation
	config        atomic.Pointer[runtimeConfig]
	audit         *slog.Logger
	mu            sync.Mutex
	active        map[string]map[string]int
	temporary     map[string]*temporaryNode
	online        map[string]*ssh.ServerConn
	tunnelVersion string
	tunnelChanged chan struct{}
}

type forwardAddress struct {
	Host string
	Port uint32
}

type forwardedConnection struct {
	Destination     string
	DestinationPort uint32
	Origin          string
	OriginPort      uint32
}

func newServer(config *runtimeConfig, audit *slog.Logger) *server {
	server := &server{temporary: make(map[string]*temporaryNode), clock: timer.NewTimeWheel(100*time.Millisecond, 512), audit: audit, invitations: make(map[[32]byte]invitation), online: make(map[string]*ssh.ServerConn)}
	server.config.Store(config)
	return server
}

func (s *server) serve(ctx context.Context) error {
	listener, err := net.Listen("tcp", s.config.Load().Listen)
	if err != nil {
		return err
	}
	defer listener.Close()
	s.clock.Start()
	defer s.clock.Stop()
	stop := context.AfterFunc(ctx, func() { listener.Close() })
	defer stop()
	for {
		socket, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go s.handle(ctx, socket)
	}
}

func (s *server) authenticate(metadata ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
	fingerprint := ssh.FingerprintSHA256(key)
	alias := metadata.User()
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg := s.config.Load()
	identity := cfg.operatorKeys[fingerprint]
	name := alias
	alias = cfg.aliases[name]
	if s.temporary[name] != nil {
		alias = name
	}
	if registered := cfg.nodeKeys[fingerprint]; registered != "" {
		alias = registered
	}
	role := "operator"
	if alias != "" && s.matchesNode(cfg, alias, fingerprint) {
		identity = alias
		role = "node"
	} else if !s.allowed(cfg, alias, identity) {
		s.audit.Info("access rejected", "operator", cfg.Operators[identity].Name, "operatorID", identity, "node", name, "nodeID", alias, "key", fingerprint, "source", metadata.RemoteAddr().String())
		return nil, fmt.Errorf("access denied")
	}
	extensions := map[string]string{"nodeID": alias, "identity": identity, "role": role, "key": fingerprint}
	if s.temporary[alias] != nil {
		extensions["temporary"] = "true"
	}
	return &ssh.Permissions{Extensions: extensions}, nil
}

func (s *server) handle(ctx context.Context, socket net.Conn) {
	defer socket.Close()
	stop := context.AfterFunc(ctx, func() { socket.Close() })
	defer stop()
	settings := &ssh.ServerConfig{PublicKeyCallback: s.authenticate, MaxAuthTries: 6}
	settings.AddHostKey(s.config.Load().hostSigner)
	socket.SetDeadline(time.Now().Add(handshakeTimeout))
	connection, channels, requests, err := ssh.NewServerConn(socket, settings)
	if err != nil {
		return
	}
	socket.SetDeadline(time.Time{})
	defer connection.Close()
	done := make(chan struct{})
	defer close(done)
	go s.keepAlive(connection, socket, done)
	if connection.Permissions.Extensions["role"] == "node" {
		go rejectChannels(channels)
		s.register(connection, requests)
		return
	}
	go ssh.DiscardRequests(requests)
	for channel := range channels {
		if channel.ChannelType() != "session" {
			channel.Reject(ssh.Prohibited, "only session channels are permitted")
			continue
		}
		go s.session(connection, channel)
	}
}

func (s *server) keepAlive(connection ssh.Conn, socket net.Conn, done <-chan struct{}) {
	for {
		tick := make(chan struct{})
		s.clock.AfterFunc(30*time.Second, func() { close(tick) })
		select {
		case <-done:
			return
		case <-tick:
			socket.SetReadDeadline(time.Now().Add(handshakeTimeout))
			_, _, err := connection.SendRequest("keepalive@openssh.com", true, nil)
			socket.SetReadDeadline(time.Time{})
			if err != nil {
				return
			}
		}
	}
}

func rejectChannels(channels <-chan ssh.NewChannel) {
	for channel := range channels {
		channel.Reject(ssh.Prohibited, "node registration only")
	}
}

func (s *server) register(connection *ssh.ServerConn, requests <-chan *ssh.Request) {
	alias := connection.Permissions.Extensions["nodeID"]
	defer s.unregister(alias, connection)

	for request := range requests {
		var address forwardAddress
		accepted := false
		if ssh.Unmarshal(request.Payload, &address) == nil && address.Host == "127.0.0.1" {
			switch request.Type {
			case "tcpip-forward":
				s.mu.Lock()
				cfg := s.config.Load()
				port := cfg.Nodes[alias].ForwardPort
				if n := s.temporary[alias]; n != nil {
					port = n.ForwardPort
				}
				if request.WantReply && s.online[alias] == nil && s.matchesNode(cfg, alias, connection.Permissions.Extensions["key"]) && port == address.Port {
					s.online[alias] = connection
					if s.temporary[alias] != nil {
						s.notifyTunnels()
					}
					accepted = true
					s.audit.Info("node online", "nodeID", alias, "node", s.nodeName(alias), "source", connection.RemoteAddr().String())
				}
				s.mu.Unlock()
			case "cancel-tcpip-forward":
				accepted = s.unregister(alias, connection)
			}
		}
		if request.WantReply {
			request.Reply(accepted, nil)
		}
	}
}

func (s *server) unregister(alias string, connection *ssh.ServerConn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.online[alias] != connection {
		return false
	}
	delete(s.online, alias)
	if n := s.temporary[alias]; n != nil {
		// One-shot tunnels never reconnect. A stale timer checks node identity.
		delete(s.temporary, alias)
		s.notifyTunnels()
		s.audit.Info("node offline", "nodeID", alias, "node", alias, "group", n.group, "temporary", true)
	} else {
		s.audit.Info("node offline", "nodeID", alias, "node", s.nodeName(alias))
	}
	return true
}

func (s *server) connect(alias, identity, fp string) (*ssh.Client, error) {
	s.mu.Lock()
	node := s.online[alias]
	cfg := s.config.Load()
	if cfg.operatorKeys[fp] != identity || !s.allowed(cfg, alias, identity) {
		s.mu.Unlock()
		return nil, errUnauthorized
	}
	target, hostKey := cfg.Nodes[alias], cfg.targetHosts[alias]
	if n := s.temporary[alias]; n != nil {
		target, hostKey = n.nodeConfig, n.host
	}
	s.mu.Unlock()
	if node == nil {
		return nil, fmt.Errorf("node offline")
	}
	var bridge ssh.Channel
	type result struct {
		channel  ssh.Channel
		requests <-chan *ssh.Request
		err      error
	}
	opened := make(chan result)
	canceled := make(chan struct{})
	defer close(canceled)
	go func() {
		channel, requests, err := node.OpenChannel("forwarded-tcpip", ssh.Marshal(forwardedConnection{
			Destination: "127.0.0.1", DestinationPort: target.ForwardPort,
			Origin: "127.0.0.1",
		}))
		select {
		case opened <- result{channel, requests, err}:
		case <-canceled:
			if channel != nil {
				channel.Close()
			}
		}
	}()
	timeout := make(chan struct{})
	s.clock.AfterFunc(handshakeTimeout, func() { close(timeout) })
	select {
	case <-timeout:
		node.Close()
		return nil, fmt.Errorf("node channel timed out")
	case response := <-opened:
		if response.err != nil {
			return nil, response.err
		}
		bridge = response.channel
		go ssh.DiscardRequests(response.requests)
	}
	local, remote := net.Pipe()
	go func() {
		defer remote.Close()
		defer bridge.Close()
		go func() { io.Copy(bridge, remote); bridge.Close() }()
		io.Copy(remote, bridge)
	}()
	local.SetDeadline(time.Now().Add(handshakeTimeout))

	hostAlgorithms := []string{hostKey.Type()}
	if hostKey.Type() == ssh.KeyAlgoRSA {
		hostAlgorithms = []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}
	}
	connection, channels, requests, err := ssh.NewClientConn(local, alias, &ssh.ClientConfig{
		HostKeyAlgorithms: hostAlgorithms,
		User:              target.Account,
		Auth:              []ssh.AuthMethod{ssh.PublicKeys(cfg.targetSigner)},
		HostKeyCallback:   ssh.FixedHostKey(hostKey),
	})
	if err != nil {
		local.Close()
		return nil, err
	}
	local.SetDeadline(time.Time{})
	return ssh.NewClient(connection, channels, requests), nil
}
