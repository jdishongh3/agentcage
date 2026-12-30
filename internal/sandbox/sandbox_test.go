//go:build linux

package sandbox

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"testing"

	"github.com/jdishongh3/agentcage/internal/profile"
)

func TestAttestationReceiptVerify(t *testing.T) {
	rec := &AttestationReceipt{
		ProfileName:      "mcp-airgap",
		Command:          []string{"/bin/echo", "ok"},
		CommandSHA256:    "abc",
		LandlockABI:      11,
		LandlockEnforced: true,
		SeccompArch:      "x86_64",
		SeccompBPFSHA256: "def",
		SeccompInsns:     74,
		NamespacesActive: true,
		NoNewPrivs:       true,
		NetworkMode:      "airgap",
		ScrubbedEnvCount: 0,
		ScrubbedEnvKeys:  []string{},
		ExitCode:         0,
		DurationMS:       4.2,
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	rec.ReceiptSHA256 = hex.EncodeToString(sum[:])

	if err := rec.Verify(); err != nil {
		t.Fatalf("expected valid receipt to verify, got: %v", err)
	}

	// Tampering any attested field MUST fail verification.
	tampered := *rec
	tampered.NetworkMode = "allow"
	if err := tampered.Verify(); err == nil {
		t.Fatalf("expected tampered receipt to fail Verify()")
	}

	var nilRec *AttestationReceipt
	if err := nilRec.Verify(); err == nil {
		t.Fatalf("expected nil receipt to fail Verify()")
	}
}

func TestRunInputValidationFailClosed(t *testing.T) {
	if _, err := Run(RunConfig{}); err == nil {
		t.Fatalf("expected error on empty command")
	}

	p, _ := profile.Builtin("mcp-airgap")
	p.NetworkMode = "invalid-mode"
	if _, err := Run(RunConfig{Profile: p, Command: []string{"/bin/echo", "hi"}}); err == nil {
		t.Fatalf("expected invalid network_mode to fail closed")
	}

	p2, _ := profile.Builtin("mcp-airgap")
	if _, err := Run(RunConfig{Profile: p2, Command: []string{"/bin/echo", "hi"}, ExtraROPaths: []string{"/tmp\x00bad"}}); err == nil {
		t.Fatalf("expected NUL byte in ExtraROPaths to be rejected")
	}

	if _, err := mbToBytesSafe(math.MaxUint64); err == nil {
		t.Fatalf("expected uint64 MB-to-bytes overflow to return error")
	}

	p3, _ := profile.Builtin("mcp-airgap")
	if _, err := Run(RunConfig{Profile: p3, Command: []string{"/bin/echo", "hi"}, Timeout: -1}); err == nil {
		t.Fatalf("expected negative timeout to be rejected")
	}
	if _, err := Run(RunConfig{Profile: p3, Command: []string{"/bin/echo", "bad\x00arg"}}); err == nil {
		t.Fatalf("expected NUL byte in command args to be rejected")
	}
}
