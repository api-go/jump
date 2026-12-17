package main

import (
	"bytes"
	"fmt"
	"regexp"

	"github.com/api-go/cast"
	"github.com/api-go/file"
	"github.com/api-go/safe"
	"golang.org/x/crypto/ssh"
)

type config struct {
	Listen                 string
	HostKeyPath            string
	TargetKeyPath          string
	AdminListen            string
	AdminDiscoveryRegistry string
	AdminDiscoveryIP       string
	AdminProxyIPs          []string
	AdminTLSCert           string
	AdminTLSKey            string
	APIKeysPath            string
	AdminUser              string
	AdminPasswordHash      string
	PolicyPath             string
	AuditPath              string
	UIPath                 string
}

type policy struct {
	Nodes     map[string]nodeConfig
	Operators map[string]operatorConfig
	Groups    map[string]groupConfig
}

type nodeConfig struct {
	Name            string
	Account         string
	RegistrationKey string
	HostKey         string
	ForwardPort     uint32
}

type operatorConfig struct {
	Name       string
	PublicKeys []string
}

type groupConfig struct {
	Name           string
	AllowTemporary bool
	Replay         bool
	Nodes          []string
	Operators      []string
}

type runtimeConfig struct {
	config
	policy
	hostSigner   ssh.Signer
	targetSigner ssh.Signer
	aliases      map[string]string
	nodeKeys     map[string]string
	targetHosts  map[string]ssh.PublicKey
	operatorKeys map[string]string
	allowed      map[string]map[string]bool
}

var aliasPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)

func loadConfig(path string) (*runtimeConfig, error) {
	raw, err := file.ReadBytes(path)
	if err != nil {
		return nil, err
	}
	var cfg config
	if err := cast.UnmarshalYAML(raw, &cfg); err != nil {
		return nil, fmt.Errorf("invalid configuration")
	}
	if cfg.Listen == "" {
		cfg.Listen = "127.0.0.1:222"
	}
	hostSigner, err := readSigner(cfg.HostKeyPath)
	if err != nil {
		return nil, fmt.Errorf("host key: %w", err)
	}
	targetSigner, err := readSigner(cfg.TargetKeyPath)
	if err != nil {
		return nil, fmt.Errorf("target key: %w", err)
	}
	var rules policy
	if cfg.PolicyPath == "" {
		return nil, fmt.Errorf("policyPath is required")
	}
	raw, err = file.ReadBytes(cfg.PolicyPath)
	if err != nil {
		return nil, err
	}
	if err := cast.UnmarshalYAML(raw, &rules); err != nil {
		return nil, fmt.Errorf("invalid policy")
	}
	rules, changed, err := migrate(rules)
	if err != nil {
		return nil, err
	}
	result, err := compilePolicy(&runtimeConfig{config: cfg, hostSigner: hostSigner, targetSigner: targetSigner}, rules)
	if err == nil && changed {
		err = savePolicy(cfg.PolicyPath, rules)
	}
	return result, err
}

func compilePolicy(previous *runtimeConfig, rules policy) (*runtimeConfig, error) {
	result := &runtimeConfig{
		config: previous.config, policy: rules, hostSigner: previous.hostSigner, targetSigner: previous.targetSigner,
		aliases: map[string]string{}, nodeKeys: map[string]string{}, targetHosts: map[string]ssh.PublicKey{},
		operatorKeys: map[string]string{}, allowed: map[string]map[string]bool{},
	}
	for alias, node := range rules.Nodes {
		if !validID.MatchString(alias) || result.aliases[node.Name] != "" || !aliasPattern.MatchString(node.Name) || node.Account == "" || node.ForwardPort == 0 || node.ForwardPort > 65535 {
			return nil, fmt.Errorf("invalid node %q", alias)
		}
		key, err := parsePublicKey(node.RegistrationKey)
		if err != nil {
			return nil, fmt.Errorf("invalid registration key for %q", alias)
		}
		fingerprint := ssh.FingerprintSHA256(key)
		if result.nodeKeys[fingerprint] != "" {
			return nil, fmt.Errorf("duplicate node key")
		}
		result.nodeKeys[fingerprint] = alias
		result.aliases[node.Name] = alias
		host, err := parsePublicKey(node.HostKey)
		if err != nil {
			return nil, fmt.Errorf("invalid target host key for %q", alias)
		}
		result.targetHosts[alias] = host
		result.allowed[alias] = map[string]bool{}
	}
	names := map[string]bool{}
	for name, operator := range rules.Operators {
		if !validID.MatchString(name) || !validName(operator.Name) || names[operator.Name] {
			return nil, fmt.Errorf("invalid or duplicate operator")
		}
		names[operator.Name] = true
		for _, value := range operator.PublicKeys {
			key, err := parsePublicKey(value)
			if err != nil {
				return nil, fmt.Errorf("invalid operator key for %q", name)
			}
			fingerprint := ssh.FingerprintSHA256(key)
			if name == "" || result.operatorKeys[fingerprint] != "" || result.nodeKeys[fingerprint] != "" {
				return nil, fmt.Errorf("invalid or duplicate operator key")
			}
			result.operatorKeys[fingerprint] = name
		}
	}
	clear(names)
	for name, group := range rules.Groups {
		if !validID.MatchString(name) || !validName(group.Name) || names[group.Name] {
			return nil, fmt.Errorf("invalid or duplicate group")
		}
		names[group.Name] = true
		for _, operator := range group.Operators {
			if _, ok := rules.Operators[operator]; !ok {
				return nil, fmt.Errorf("unknown operator in group %q", name)
			}
		}
		for _, alias := range group.Nodes {
			if result.allowed[alias] == nil {
				return nil, fmt.Errorf("unknown node in group %q", name)
			}
			for _, operator := range group.Operators {
				result.allowed[alias][operator] = true
			}
		}
	}
	return result, nil
}

func readSigner(path string) (ssh.Signer, error) {
	data, err := file.ReadBytes(path)
	if err != nil {
		return nil, err
	}
	defer safe.ZeroMemory(data)
	if ciphertext, sealed := bytes.CutPrefix(data, []byte(keyHeader)); sealed {
		plain, err := confAES.DecryptBytes(ciphertext)
		if err != nil {
			return nil, fmt.Errorf("cannot open private key with confAES")
		}
		defer safe.ZeroMemory(plain)
		return ssh.ParsePrivateKey(plain)
	}
	return ssh.ParsePrivateKey(data)
}

const keyHeader = "jump:confAES:v1\n"

func sealKey(path string) error {
	raw, err := file.ReadBytes(path)
	if err != nil {
		return err
	}
	defer safe.ZeroMemory(raw)
	if bytes.HasPrefix(raw, []byte(keyHeader)) {
		_, err := readSigner(path)
		return err
	}
	if _, err := ssh.ParsePrivateKey(raw); err != nil {
		return err
	}
	ciphertext, err := confAES.EncryptBytesAutoIV(raw)
	if err != nil {
		return err
	}
	check, err := confAES.DecryptBytes(ciphertext)
	defer safe.ZeroMemory(check)
	if err != nil || !bytes.Equal(raw, check) {
		return fmt.Errorf("confAES round trip failed")
	}
	return persistPolicy(path, append([]byte(keyHeader), ciphertext...))
}

func parsePublicKey(raw string) (ssh.PublicKey, error) {
	key, _, options, rest, err := ssh.ParseAuthorizedKey([]byte(raw))
	if err != nil || len(options) > 0 || len(rest) > 0 {
		return nil, fmt.Errorf("expected one unadorned SSH public key")
	}
	return key, nil
}
