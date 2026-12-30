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

	// ABI v6 IPC/signal scoping
	if HandledScopeMaskForABI(5) != 0 {
		t.Fatalf("ABI v5 must not enable scope mask")
	}
	if s6 := HandledScopeMaskForABI(6); s6 != (ScopeAbstractUnixSocket | ScopeSignal) {
		t.Fatalf("ABI v6 scope mask mismatch: got 0x%x", s6)
	}

	// ABI v9 pathname UNIX socket restriction
	if HandledFSMaskForABI(8)&AccessFSResolveUnix != 0 {
		t.Fatalf("ABI v8 must not include AccessFSResolveUnix")
	}
	if HandledFSMaskForABI(9)&AccessFSResolveUnix == 0 {
		t.Fatalf("ABI v9 must include AccessFSResolveUnix")
	}

	// Writable directory mask must exclude device node creation and external UNIX socket resolution
	rwDir := ReadWriteMaskForABI(10, true)
	if rwDir&AccessFSMakeChar != 0 || rwDir&AccessFSMakeBlock != 0 {
		t.Fatalf("RW dir mask must not grant device node creation (MAKE_CHAR/MAKE_BLOCK)")
	}
	if rwDir&AccessFSResolveUnix != 0 {
		t.Fatalf("RW dir mask must not grant external UNIX socket resolution (RESOLVE_UNIX)")
	}

	// ABI v4 TCP and ABI v10 UDP network masks
	if HandledNetMaskForABI(3, true) != 0 {
		t.Fatalf("ABI v3 must not enable net mask")
	}
	if m4 := HandledNetMaskForABI(4, true); m4 != (AccessNetBindTCP | AccessNetConnectTCP) {
		t.Fatalf("ABI v4 net mask mismatch: got 0x%x", m4)
	}
	if m10 := HandledNetMaskForABI(10, true); m10 != (AccessNetBindTCP | AccessNetConnectTCP | AccessNetBindUDP | AccessNetConnectSendUDP) {
		t.Fatalf("ABI v10 net mask must include TCP+UDP, got 0x%x", m10)
	}
	if HandledNetMaskForABI(10, false) != 0 {
		t.Fatalf("net mask must be 0 when blockNet=false")
	}
}
