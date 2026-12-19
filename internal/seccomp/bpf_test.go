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
