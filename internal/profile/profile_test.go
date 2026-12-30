package profile

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestZeroTrustEnvScrubber(t *testing.T) {
	p, err := Builtin("mcp-airgap")
	if err != nil {
		t.Fatal(err)
	}
	hostEnv := []string{
		"PATH=/usr/bin:/bin",
		"LANG=C.UTF-8",
		"OPENAI_API_KEY=CANARY_OPENAI_SECRET",
		"AWS_SECRET_ACCESS_KEY=CANARY_AWS_SECRET",
		"GITHUB_TOKEN=CANARY_GH_SECRET",
		"SSH_AUTH_SOCK=/tmp/ssh-agent.sock",
		"STRIPE_API_KEY=CANARY_STRIPE_SECRET",
	}
	// Even if someone passes OPENAI_API_KEY in extraAllow, sensitive-key defense MUST still strip it
	clean, stripped := ScrubEnv(hostEnv, p, []string{"OPENAI_API_KEY"})
	if len(clean) != 2 {
		t.Fatalf("expected exactly 2 clean env vars (PATH, LANG), got %v", clean)
	}
	if len(stripped) != 5 {
		t.Fatalf("expected 5 scrubbed secrets, got %v", stripped)
	}
	joined := strings.Join(clean, "\n")
	if strings.Contains(joined, "CANARY_") {
		t.Fatalf("secret leaked into scrubbed env!")
	}
}

func TestEnvScrubberInjectionAndDuplicates(t *testing.T) {
	p, err := Builtin("mcp-airgap")
	if err != nil {
		t.Fatal(err)
	}
	hostEnv := []string{
		"PATH=/first",
		"PATH=/second",
		"=emptykey",
		"LD_PRELOAD=/tmp/evil.so",
		"NODE_OPTIONS=--require=/tmp/evil.js",
		"PYTHONSTARTUP=/tmp/evil.py",
		"BASH_ENV=/tmp/evil.sh",
		"KUBECONFIG=/home/user/.kube/config",
		"AGENTCAGE_INTERNAL_INIT_SPEC={}",
	}
	// Even when explicitly allowlisted, loader/hook/internal vars MUST be stripped.
	clean, _ := ScrubEnv(hostEnv, p, []string{"LD_PRELOAD", "NODE_OPTIONS", "PYTHONSTARTUP", "BASH_ENV", "KUBECONFIG", "AGENTCAGE_INTERNAL_INIT_SPEC"})
	if len(clean) != 1 || clean[0] != "PATH=/second" {
		t.Fatalf("expected deduplicated PATH=/second only, got %v", clean)
	}

	// Internal control var MUST be stripped even when ScrubEnvironment == false.
	p.ScrubEnvironment = false
	clean2, stripped2 := ScrubEnv([]string{"SAFE=1", "AGENTCAGE_INTERNAL_INIT_SPEC=secret"}, p, nil)
	if len(clean2) != 1 || clean2[0] != "SAFE=1" {
		t.Fatalf("expected internal spec stripped even with ScrubEnvironment=false, got %v", clean2)
	}
	if len(stripped2) != 1 || stripped2[0] != "AGENTCAGE_INTERNAL_INIT_SPEC" {
		t.Fatalf("expected stripped internal key recorded, got %v", stripped2)
	}
}

func TestProfileValidationAndShippedJSON(t *testing.T) {
	// Normalize case/whitespace and fail closed on unknown network modes.
	p := Profile{NetworkMode: " AIRGAP "}
	if err := p.NormalizeAndValidate(); err != nil || p.NetworkMode != "airgap" {
		t.Fatalf("expected AIRGAP normalized to airgap, got %q (err=%v)", p.NetworkMode, err)
	}
	pAllow := Profile{NetworkMode: "Allow"}
	if err := pAllow.NormalizeAndValidate(); err != nil || pAllow.NetworkMode != "allow" {
		t.Fatalf("expected Allow normalized to allow, got %q (err=%v)", pAllow.NetworkMode, err)
	}
	for _, bad := range []string{"none", "air-gap", "disabled", "off"} {
		pb := Profile{NetworkMode: bad}
		if err := pb.NormalizeAndValidate(); err == nil {
			t.Fatalf("expected network_mode=%q to fail closed", bad)
		}
	}
	pNul := Profile{NetworkMode: "airgap", ReadOnlyPaths: []string{"/usr\x00/evil"}}
	if err := pNul.NormalizeAndValidate(); err == nil {
		t.Fatalf("expected NUL byte in ReadOnlyPaths to be rejected")
	}

	// Verify all shipped JSON profiles load and validate cleanly.
	for _, name := range []string{"mcp-airgap.json", "coding-agent.json", "untrusted-parser.json"} {
		fp := filepath.Join("..", "..", "profiles", name)
		loaded, err := LoadFile(fp)
		if err != nil {
			t.Fatalf("LoadFile(%s) failed: %v", fp, err)
		}
		if loaded.NetworkMode != "airgap" {
			t.Fatalf("shipped profile %s expected airgap, got %q", name, loaded.NetworkMode)
		}
	}

	// Verify LoadFile fails closed on unknown policy keys (typo protection) and trailing JSON.
	tmpDir := t.TempDir()
	typoPath := filepath.Join(tmpDir, "typo.json")
	if err := os.WriteFile(typoPath, []byte(`{"name":"typo","block_dangerous_syscall":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFile(typoPath); err == nil {
		t.Fatalf("expected LoadFile to fail closed on unknown JSON field typo")
	}

	trailPath := filepath.Join(tmpDir, "trailing.json")
	if err := os.WriteFile(trailPath, []byte(`{"name":"ok","network_mode":"airgap"}{"extra":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFile(trailPath); err == nil {
		t.Fatalf("expected LoadFile to reject trailing JSON data")
	}
}
