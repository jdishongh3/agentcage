package profile

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
)

// ResourceLimits specifies kernel RLIMIT bounds enforced prior to execve.
type ResourceLimits struct {
	MaxMemoryMB    uint64 `json:"max_memory_mb"`
	MaxCPUSeconds  uint64 `json:"max_cpu_seconds"`
	MaxOpenFiles   uint64 `json:"max_open_files"`
	MaxProcesses   uint64 `json:"max_processes"`
	MaxFileSizeMB  uint64 `json:"max_file_size_mb"`
}

// Profile defines the declarative Linux kernel containment policy for a caged process.
type Profile struct {
	Name                   string         `json:"name"`
	Description            string         `json:"description"`
	NetworkMode            string         `json:"network_mode"` // "airgap" | "allow"
	EnableNamespaces       bool           `json:"enable_namespaces"`
	RequireNamespaces      bool           `json:"require_namespaces"`
	BlockDangerousSyscalls bool           `json:"block_dangerous_syscalls"`
	BlockIOUring           bool           `json:"block_io_uring"`
	BlockExecAfterInit     bool           `json:"block_exec_after_init"`
	ScrubEnvironment       bool           `json:"scrub_environment"`
	AllowedEnvKeys         []string       `json:"allowed_env_keys"`
	ReadOnlyPaths          []string       `json:"read_only_paths"`
	ReadWritePaths         []string       `json:"read_write_paths"`
	Limits                 ResourceLimits `json:"limits"`
}

// Builtin returns one of the built-in hardened containment profiles.
func Builtin(name string) (Profile, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "", "mcp-airgap":
		return Profile{
			Name:                   "mcp-airgap",
			Description:            "Air-gapped containment for untrusted MCP servers (no IP networking, strict Landlock allowlist, hostile syscall BPF filter, env secret scrub).",
			NetworkMode:            "airgap",
			EnableNamespaces:       true,
			RequireNamespaces:      false,
			BlockDangerousSyscalls: true,
			BlockIOUring:           true,
			ScrubEnvironment:       true,
			AllowedEnvKeys:         []string{"PATH", "LANG", "LC_ALL", "TERM", "TZ", "TMPDIR"},
			ReadOnlyPaths:          []string{"/usr", "/lib", "/lib64", "/bin", "/sbin", "/etc/ld.so.cache", "/etc/ld.so.conf", "/etc/ld.so.conf.d", "/etc/alternatives"},
			ReadWritePaths:         []string{"/dev/null", "/dev/zero", "/dev/urandom"},
			Limits: ResourceLimits{
				MaxMemoryMB:   512,
				MaxCPUSeconds: 30,
				MaxOpenFiles:  128,
				MaxProcesses:  32,
				MaxFileSizeMB: 32,
			},
		}, nil
	case "coding-agent":
		return Profile{
			Name:                   "coding-agent",
			Description:            "Sandboxed AI coding agent profile blocking host credentials (~/.ssh, ~/.aws, ~/.env), escape syscalls, and outbound exfiltration.",
			NetworkMode:            "airgap",
			EnableNamespaces:       true,
			RequireNamespaces:      false,
			BlockDangerousSyscalls: true,
			BlockIOUring:           true,
			ScrubEnvironment:       true,
			AllowedEnvKeys:         []string{"PATH", "LANG", "LC_ALL", "TERM", "TZ", "TMPDIR", "GOPATH", "GOCACHE", "PYTHONDONTWRITEBYTECODE"},
			ReadOnlyPaths:          []string{"/usr", "/lib", "/lib64", "/bin", "/sbin", "/etc/ld.so.cache", "/etc/ld.so.conf", "/etc/ld.so.conf.d", "/etc/alternatives", "/etc/ssl/certs"},
			ReadWritePaths:         []string{"/dev/null", "/dev/zero", "/dev/urandom"},
			Limits: ResourceLimits{
				MaxMemoryMB:   1024,
				MaxCPUSeconds: 120,
				MaxOpenFiles:  256,
				MaxProcesses:  64,
				MaxFileSizeMB: 64,
			},
		}, nil
	case "untrusted-parser":
		return Profile{
			Name:                   "untrusted-parser",
			Description:            "Room-1 Airlock parser profile with tight memory/CPU/process bounds and zero ambient credentials.",
			NetworkMode:            "airgap",
			EnableNamespaces:       true,
			RequireNamespaces:      false,
			BlockDangerousSyscalls: true,
			BlockIOUring:           true,
			ScrubEnvironment:       true,
			AllowedEnvKeys:         []string{"PATH", "LANG", "LC_ALL", "TZ", "TMPDIR"},
			ReadOnlyPaths:          []string{"/usr", "/lib", "/lib64", "/bin", "/etc/ld.so.cache"},
			ReadWritePaths:         []string{"/dev/null", "/dev/zero", "/dev/urandom"},
			Limits: ResourceLimits{
				MaxMemoryMB:   256,
				MaxCPUSeconds: 10,
				MaxOpenFiles:  64,
				MaxProcesses:  16,
				MaxFileSizeMB: 8,
			},
		}, nil
	default:
		return Profile{}, fmt.Errorf("unknown built-in profile %q (available: mcp-airgap, coding-agent, untrusted-parser)", name)
	}
}

// LoadFile loads a Profile from a JSON file on disk, rejecting unknown security fields
// and trailing JSON garbage to prevent silent fail-open policy typos.
func LoadFile(path string) (Profile, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Profile{}, err
	}
	var p Profile
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return Profile{}, fmt.Errorf("parse profile %s: %w", path, err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return Profile{}, fmt.Errorf("parse profile %s: unexpected trailing JSON data", path)
	}
	if err := p.NormalizeAndValidate(); err != nil {
		return Profile{}, fmt.Errorf("invalid profile %s: %w", path, err)
	}
	return p, nil
}

// NormalizeAndValidate canonicalizes policy fields and fails closed on unknown modes
// (preventing case/typo differentials such as "Airgap" or "none" from disabling network airgap).
func (p *Profile) NormalizeAndValidate() error {
	mode := strings.ToLower(strings.TrimSpace(p.NetworkMode))
	if mode == "" {
		mode = "airgap"
	}
	switch mode {
	case "airgap", "allow":
		p.NetworkMode = mode
	default:
		return fmt.Errorf("unsupported network_mode %q (must be \"airgap\" or \"allow\")", p.NetworkMode)
	}
	for _, path := range p.ReadOnlyPaths {
		if strings.ContainsRune(path, 0) {
			return fmt.Errorf("invalid NUL byte in read_only_paths entry")
		}
	}
	for _, path := range p.ReadWritePaths {
		if strings.ContainsRune(path, 0) {
			return fmt.Errorf("invalid NUL byte in read_write_paths entry")
		}
	}
	return nil
}

const internalInitEnvPrefix = "AGENTCAGE_INTERNAL_"

var sensitiveKeyTokens = []string{
	"KEY", "SECRET", "TOKEN", "PASSWORD", "PASSWD", "CREDENTIAL", "AUTH",
	"OPENAI", "ANTHROPIC", "GEMINI", "AWS_", "GCP_", "AZURE_", "GITHUB_",
	"GITLAB_", "STRIPE_", "SLACK_", "DATABASE_URL", "SSH_", "GPG_",
	"COOKIE", "BEARER", "KUBECONFIG", "VAULT_", "PGPASS", "NETRC",
	"PRIVATE", "JWT", "SIGNING", "DSN", "CONN_STR", "CONNECTION_STRING",
	"LD_PRELOAD", "LD_AUDIT", "LD_LIBRARY_PATH", "BASH_ENV",
	"PYTHONSTARTUP", "NODE_OPTIONS", "GCONV_PATH", internalInitEnvPrefix,
}

// ScrubEnv strips ambient secrets and non-allowlisted environment variables.
// Returns `(cleanEnv, strippedKeys)` so attestation receipts record which keys were scrubbed
// without ever recording their secret values.
func ScrubEnv(environ []string, p Profile, extraAllow []string) ([]string, []string) {
	stripped := make([]string, 0)
	if !p.ScrubEnvironment {
		// Always strip internal agentcage control variables even when scrubbing is disabled.
		clean := make([]string, 0, len(environ))
		for _, entry := range environ {
			k, _, ok := strings.Cut(entry, "=")
			if !ok || k == "" {
				continue
			}
			if strings.HasPrefix(strings.ToUpper(k), internalInitEnvPrefix) {
				stripped = append(stripped, k)
				continue
			}
			clean = append(clean, entry)
		}
		sort.Strings(stripped)
		return clean, stripped
	}
	allow := make(map[string]bool, len(p.AllowedEnvKeys)+len(extraAllow))
	for _, k := range p.AllowedEnvKeys {
		allow[k] = true
	}
	for _, k := range extraAllow {
		allow[k] = true
	}

	// Keep last occurrence for allowed keys to avoid duplicate-key shadowing differentials.
	cleanIdx := make(map[string]int, len(allow))
	clean := make([]string, 0, len(allow))
	for _, entry := range environ {
		k, _, ok := strings.Cut(entry, "=")
		if !ok || k == "" {
			continue
		}
		if allow[k] && !isSensitiveKey(k) {
			if idx, exists := cleanIdx[k]; exists {
				clean[idx] = entry
			} else {
				cleanIdx[k] = len(clean)
				clean = append(clean, entry)
			}
		} else {
			stripped = append(stripped, k)
		}
	}
	sort.Strings(stripped)
	return clean, stripped
}

func isSensitiveKey(key string) bool {
	upper := strings.ToUpper(key)
	for _, tok := range sensitiveKeyTokens {
		if strings.Contains(upper, tok) {
			return true
		}
	}
	return false
}
