//go:build linux

package seccomp

import (
	"strings"
	"syscall"
	"testing"
)

func TestBPFCompilerAndVMVerification(t *testing.T) {
	prog := Compile(CompileOptions{
		BlockIPNetworking:      true,
		BlockDangerousSyscalls: true,
		BlockIOUring:           true,
	})
	if prog.Length < 20 {
		t.Fatalf("expected >=20 BPF instructions, got %d", prog.Length)
	}
	if len(prog.SHA256) != 64 {
		t.Fatalf("expected 64-char SHA-256 digest, got %q", prog.SHA256)
	}

	retEperm := RetErrnoMask | uint32(syscall.EPERM)

	// 1. Arch mismatch (32-bit i386 bypass attempt) MUST return KILL_PROCESS
	ret, _, err := prog.Simulate(0x40000003, 0, 0)
	if err != nil || ret != RetKillProcess {
		t.Fatalf("expected KILL_PROCESS on arch mismatch, got 0x%x (err=%v)", ret, err)
	}

	// 2. socket(AF_INET / AF_INET6 / AF_PACKET) MUST return EPERM; socket(AF_UNIX) MUST return ALLOW
	for _, domain := range []uint32{2, 10, 17} {
		ret, _, err = prog.Simulate(AuditArchNative, SysSocket, domain)
		if err != nil || ret != retEperm {
			t.Fatalf("expected EPERM on socket(domain=%d), got 0x%x (err=%v)", domain, ret, err)
		}
	}
	ret, _, err = prog.Simulate(AuditArchNative, SysSocket, 1) // AF_UNIX
	if err != nil || ret != RetAllow {
		t.Fatalf("expected ALLOW on socket(AF_UNIX), got 0x%x (err=%v)", ret, err)
	}

	// 3. Every single dangerous + io_uring syscall MUST return EPERM
	allDenied := append(append([]NamedSyscall{}, DangerousSyscalls...), IOUringSyscalls...)
	for _, sc := range allDenied {
		ret, _, err = prog.Simulate(AuditArchNative, sc.NR, 0)
		if err != nil || ret != retEperm {
			t.Fatalf("expected EPERM for %s (nr=%d), got 0x%x (err=%v)", sc.Name, sc.NR, ret, err)
		}
	}

	// 4. Normal read/write syscalls MUST return ALLOW
	ret, _, err = prog.Simulate(AuditArchNative, 0, 0)
	if err != nil || ret != RetAllow {
		t.Fatalf("expected ALLOW on benign syscall 0, got 0x%x (err=%v)", ret, err)
	}

	// 5. Disassembly includes arch, SHA256, and key labels
	dis := prog.Disassemble()
	for _, needle := range []string{ArchName, "ptrace", "io_uring_setup", "AF_INET", "KILL_PROCESS"} {
		if !strings.Contains(dis, needle) {
			t.Fatalf("disassembly missing %q", needle)
		}
	}
}

func TestBPFHardenedAttackSurface(t *testing.T) {
	prog := Compile(CompileOptions{
		BlockIPNetworking:      true,
		BlockDangerousSyscalls: true,
		BlockIOUring:           true,
		BlockExecAfterInit:     true,
	})
	retEperm := RetErrnoMask | uint32(syscall.EPERM)
	retEnosys := RetErrnoMask | uint32(syscall.ENOSYS)

	// 1. x32 ABI syscall bypass (x86_64 bit 30) MUST return KILL_PROCESS
	if X32SyscallBit != 0 {
		for _, nr := range []uint32{SysSocket, 101, 425, 0} {
			ret, _, err := prog.Simulate(AuditArchNative, X32SyscallBit|nr, 0)
			if err != nil || ret != RetKillProcess {
				t.Fatalf("expected KILL_PROCESS on x32 syscall 0x%x, got 0x%x (err=%v)", X32SyscallBit|nr, ret, err)
			}
		}
	}

	// 2. Strict AF_UNIX allowlist on BOTH socket and socketpair: block AF_NETLINK (16), AF_VSOCK (40),
	//    AF_BLUETOOTH (31), AF_ALG (38), AF_XDP (44), AF_INET (2), AF_INET6 (10), AF_PACKET (17).
	for _, sc := range []uint32{SysSocket, SysSocketpair} {
		for _, fam := range []uint32{0, 2, 10, 16, 17, 29, 30, 31, 38, 40, 44} {
			ret, _, err := prog.Simulate(AuditArchNative, sc, fam)
			if err != nil || ret != retEperm {
				t.Fatalf("expected EPERM for syscall=%d domain=%d, got 0x%x (err=%v)", sc, fam, ret, err)
			}
		}
		ret, _, err := prog.Simulate(AuditArchNative, sc, 1) // AF_UNIX
		if err != nil || ret != RetAllow {
			t.Fatalf("expected ALLOW for syscall=%d AF_UNIX, got 0x%x (err=%v)", sc, ret, err)
		}
	}

	// 3. Nested namespace creation via clone(CLONE_NEW*) MUST return EPERM; normal thread clone MUST ALLOW.
	nsFlags := []uint32{
		0x00000080, // CLONE_NEWTIME
		0x00020000, // CLONE_NEWNS
		0x02000000, // CLONE_NEWCGROUP
		0x04000000, // CLONE_NEWUTS
		0x08000000, // CLONE_NEWIPC
		0x10000000, // CLONE_NEWUSER
		0x20000000, // CLONE_NEWPID
		0x40000000, // CLONE_NEWNET
	}
	for _, fl := range nsFlags {
		ret, _, err := prog.Simulate(AuditArchNative, SysClone, fl|17)
		if err != nil || ret != retEperm {
			t.Fatalf("expected EPERM for clone(0x%x), got 0x%x (err=%v)", fl, ret, err)
		}
	}
	// Normal Go/pthread thread creation flags (CLONE_VM|FS|FILES|SIGHAND|THREAD|SYSVSEM|SETTLS|PARENT_SETTID|CHILD_CLEARTID)
	ret, _, err := prog.Simulate(AuditArchNative, SysClone, 0x003d0f00)
	if err != nil || ret != RetAllow {
		t.Fatalf("expected ALLOW for normal thread clone, got 0x%x (err=%v)", ret, err)
	}
	// clone3 MUST return ENOSYS so glibc/musl fall back to filtered clone.
	ret, _, err = prog.Simulate(AuditArchNative, SysClone3, 0)
	if err != nil || ret != retEnosys {
		t.Fatalf("expected ENOSYS for clone3, got 0x%x (err=%v)", ret, err)
	}

	// 4. BlockExecAfterInit blocks memfd_create and execveat.
	for _, sc := range FilelessExecSyscalls {
		ret, _, err = prog.Simulate(AuditArchNative, sc.NR, 0)
		if err != nil || ret != retEperm {
			t.Fatalf("expected EPERM for %s (nr=%d), got 0x%x (err=%v)", sc.Name, sc.NR, ret, err)
		}
	}

	// 5. Short/empty SHA-256 in Disassemble MUST not panic.
	emptyProg := &Program{Arch: ArchName, SHA256: "abc"}
	_ = emptyProg.Disassemble()
	if err := emptyProg.Install(); err == nil {
		t.Fatalf("expected error installing empty BPF program")
	}
}

func TestBPFExhaustiveSyscallSpaceAndBSTEfficiency(t *testing.T) {
	prog := Compile(CompileOptions{
		BlockIPNetworking:      true,
		BlockDangerousSyscalls: true,
		BlockIOUring:           true,
		BlockExecAfterInit:     true,
	})
	retEperm := RetErrnoMask | uint32(syscall.EPERM)
	retEnosys := RetErrnoMask | uint32(syscall.ENOSYS)

	deniedSet := make(map[uint32]bool)
	for _, list := range [][]NamedSyscall{DangerousSyscalls, IOUringSyscalls, FilelessExecSyscalls} {
		for _, sc := range list {
			deniedSet[sc.NR] = true
		}
	}

	// Exhaustively simulate EVERY syscall 0..512 (covering full Linux syscall table).
	maxSteps := 0
	for nr := uint32(0); nr <= 512; nr++ {
		arg0 := uint32(0)
		expected := RetAllow
		switch {
		case nr == SysSocket || nr == SysSocketpair:
			arg0 = 1 // AF_UNIX -> ALLOW
			expected = RetAllow
		case nr == SysClone:
			arg0 = 0x003d0f00 // normal thread clone -> ALLOW
			expected = RetAllow
		case nr == SysClone3:
			expected = retEnosys
		case deniedSet[nr]:
			expected = retEperm
		}
		got, steps, err := prog.Simulate(AuditArchNative, nr, arg0)
		if err != nil {
			t.Fatalf("Simulate(nr=%d) returned error: %v", nr, err)
		}
		if got != expected {
			t.Fatalf("Simulate(nr=%d): got 0x%x, want 0x%x", nr, got, expected)
		}
		if steps > maxSteps {
			maxSteps = steps
		}
	}
	// Balanced BST + bounds fast-path MUST bound worst-case steps far below linear O(N).
	if maxSteps > 25 {
		t.Fatalf("BST worst-case BPF steps too high: %d (expected <= 25)", maxSteps)
	}
	// Verify O(1) low-syscall fast-path (read/write/mmap/brk on amd64; read on arm64).
	if _, steps, err := prog.Simulate(AuditArchNative, 0, 0); err != nil || steps > 14 {
		t.Fatalf("expected fast-path ALLOW for syscall 0 in <=14 steps, got steps=%d err=%v", steps, err)
	}

	// Verify empty-deny compilation works cleanly (all options disabled).
	minProg := Compile(CompileOptions{})
	if ret, _, err := minProg.Simulate(AuditArchNative, 101, 0); err != nil || ret != RetAllow {
		t.Fatalf("expected empty-options filter to allow native syscalls, got 0x%x (err=%v)", ret, err)
	}
}
