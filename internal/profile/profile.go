package profile

import (
	"encoding/json"
	"fmt"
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

// LoadFile loads a Profile from a JSON file on disk.
func LoadFile(path string) (Profile, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Profile{}, err
	}
	var p Profile
	if err := json.Unmarshal(raw, &p); err != nil {
		return Profile{}, fmt.Errorf("parse profile %s: %w", path, err)
	}
	if p.NetworkMode == "" {
		p.NetworkMode = "airgap"
	}
	return p, nil
}

var sensitiveKeyTokens = []string{
	"KEY", "SECRET", "TOKEN", "PASSWORD", "PASSWD", "CREDENTIAL", "AUTH",
	"OPENAI", "ANTHROPIC", "GEMINI", "AWS_", "GCP_", "AZURE_", "GITHUB_",
	"GITLAB_", "STRIPE_", "SLACK_", "DATABASE_URL", "SSH_AUTH_SOCK", "COOKIE", "BEARER",
}

// ScrubEnv strips ambient secrets and non-allowlisted environment variables.
// Returns `(cleanEnv, strippedKeys)` so attestation receipts record which keys were scrubbed
// without ever recording their secret values.
func ScrubEnv(environ []string, p Profile, extraAllow []string) ([]string, []string) {
	if !p.ScrubEnvironment {
		return environ, nil
	}
	allow := make(map[string]bool, len(p.AllowedEnvKeys)+len(extraAllow))
	for _, k := range p.AllowedEnvKeys {
		allow[k] = true
	}
	for _, k := range extraAllow {
		allow[k] = true
	}

	clean := make([]string, 0, len(allow))
	stripped := make([]string, 0)
	for _, entry := range environ {
		k, _, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		if allow[k] && !isSensitiveKey(k) {
			clean = append(clean, entry)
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
