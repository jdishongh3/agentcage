//go:build linux

package landlock

import "testing"

func TestLandlockABIProbeAndMasks(t *testing.T) {
	abi := ProbeABIVersion()
	t.Logf("Host Linux kernel Landlock LSM ABI: v%d", abi)
	if abi < 0 {
		t.Fatalf("invalid negative Landlock ABI: %d", abi)
	}

	m1 := HandledFSMaskForABI(1)
	m3 := HandledFSMaskForABI(3)
	m5 := HandledFSMaskForABI(5)
	if m1&AccessFSTruncate != 0 {
		t.Fatalf("ABI v1 mask must not include ABI v3 truncate bit")
	}
	if m3&AccessFSTruncate == 0 {
		t.Fatalf("ABI v3 mask must include truncate bit")
	}
	if m5&AccessFSIoctlDev == 0 {
		t.Fatalf("ABI v5 mask must include ioctl_dev bit")
	}
	if ReadOnlyMaskForABI(5, false)&AccessFSWriteFile != 0 {
		t.Fatalf("read-only mask must never include WriteFile")
	}
}
