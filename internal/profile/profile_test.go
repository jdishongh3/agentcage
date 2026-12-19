package profile

import (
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
