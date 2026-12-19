//go:build linux

package selftest_test

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jdishongh3/agentcage/internal/selftest"
)

func TestLiveLinuxKernelBreakoutContainmentSuite(t *testing.T) {
	binPath := filepath.Join(t.TempDir(), "agentcage")
	build := exec.Command("go", "build", "-o", binPath, "../../cmd/agentcage")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("failed to build agentcage binary: %v\n%s", err, string(out))
	}

	reportPath := filepath.Join(t.TempDir(), "kernel-report.html")
	cmd := exec.Command(binPath, "selftest", "--report", reportPath)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("agentcage selftest failed: %v\n%s", err, string(out))
	}

	var rep selftest.SuiteReport
	if err := json.Unmarshal(out, &rep); err != nil {
		t.Fatalf("unmarshal selftest JSON: %v\n%s", err, string(out))
	}

	t.Logf("Kernel=%s Landlock=v%d Namespaces=%v BPF=%d insns Passed=%d/%d",
		rep.KernelArch, rep.LandlockABI, rep.NamespacesActive, rep.SeccompInsns, rep.PassedCount, rep.TotalCount)

	if !rep.AllContained || rep.PassedCount != 9 || rep.TotalCount != 9 {
		t.Fatalf("expected 9/9 live kernel containment probes to pass, got %d/%d:\n%s",
			rep.PassedCount, rep.TotalCount, string(out))
	}

	for _, p := range rep.Probes {
		t.Logf("  [%s] %-62s -> %s (%.2f ms)", p.ID, p.Name, p.ActualOutcome, p.DurationMS)
		if !p.Contained {
			t.Errorf("probe %s (%s) escaped containment: %s", p.ID, p.Name, p.ActualOutcome)
		}
	}

	htmlBytes, err := os.ReadFile(reportPath)
	if err != nil {
		t.Fatalf("read generated HTML report: %v", err)
	}
	if !strings.Contains(string(htmlBytes), "ALL 9/9 LIVE LINUX KERNEL BREAKOUT PROBES CONTAINED") {
		t.Fatalf("HTML report missing verified containment banner")
	}

	// Also verify `run --attest` produces a valid SHA-256 Attestation Receipt on a real OS command
	attestPath := filepath.Join(t.TempDir(), "receipt.json")
	runCmd := exec.Command(binPath, "run", "--profile", "mcp-airgap", "--attest", attestPath, "--", "/bin/echo", "caged-ok")
	runOut, err := runCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("agentcage run failed: %v\n%s", err, string(runOut))
	}
	if strings.TrimSpace(string(runOut)) != "caged-ok" {
		t.Fatalf("unexpected caged command stdout: %q", string(runOut))
	}
	attestRaw, err := os.ReadFile(attestPath)
	if err != nil || !strings.Contains(string(attestRaw), `"receipt_sha256"`) {
		t.Fatalf("attestation receipt missing or invalid: %v", err)
	}
}
