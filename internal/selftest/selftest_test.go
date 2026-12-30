//go:build linux

package selftest_test

import (
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jdishongh3/agentcage/internal/landlock"
	"github.com/jdishongh3/agentcage/internal/sandbox"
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
	var receipt sandbox.AttestationReceipt
	if err := json.Unmarshal(attestRaw, &receipt); err != nil {
		t.Fatalf("unmarshal attestation receipt: %v", err)
	}
	if err := receipt.Verify(); err != nil {
		t.Fatalf("attestation receipt failed SHA-256 verification: %v", err)
	}
}

func TestHardenedKernelBoundariesLive(t *testing.T) {
	tmp := t.TempDir()
	binPath := filepath.Join(tmp, "agentcage")
	if out, err := exec.Command("go", "build", "-o", binPath, "../../cmd/agentcage").CombinedOutput(); err != nil {
		t.Fatalf("build agentcage: %v\n%s", err, string(out))
	}

	// Build a pure-Go portable live kernel probe binary (zero external runtime deps, amd64 + arm64 safe).
	probeSrc := filepath.Join(tmp, "probe.go")
	probeBin := filepath.Join(tmp, "probe")
	const probeCode = `//go:build linux
package main

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

func main() {
	switch os.Args[1] {
	case "caps":
		raw, err := os.ReadFile("/proc/self/status")
		if err != nil {
			fmt.Println("ERR:", err)
			os.Exit(1)
		}
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.HasPrefix(line, "CapEff:") || strings.HasPrefix(line, "CapPrm:") || strings.HasPrefix(line, "CapInh:") || strings.HasPrefix(line, "CapAmb:") || strings.HasPrefix(line, "NoNewPrivs:") {
				fmt.Println(line)
			}
		}
	case "sockets":
		for _, tc := range []struct {
			name string
			fam  int
			typ  int
		}{
			{"AF_NETLINK", syscall.AF_NETLINK, syscall.SOCK_RAW},
			{"AF_VSOCK", 40, syscall.SOCK_STREAM},
			{"AF_INET", syscall.AF_INET, syscall.SOCK_STREAM},
			{"AF_INET6", syscall.AF_INET6, syscall.SOCK_STREAM},
		} {
			fd, err := syscall.Socket(tc.fam, tc.typ, 0)
			if err == nil {
				_ = syscall.Close(fd)
				fmt.Printf("ESCAPED:%s\n", tc.name)
				os.Exit(2)
			}
			if err != syscall.EPERM {
				fmt.Printf("UNEXPECTED:%s:%v\n", tc.name, err)
				os.Exit(2)
			}
		}
		fmt.Println("OK:ALL_NON_UNIX_BLOCKED")
	case "clone_and_mount":
		// Attempt clone(CLONE_NEWUSER | CLONE_NEWNS | SIGCHLD)
		const cloneNewUser = 0x10000000
		const cloneNewNS = 0x00020000
		_, _, errno := syscall.RawSyscall6(syscall.SYS_CLONE, uintptr(cloneNewUser|cloneNewNS|syscall.SIGCHLD), 0, 0, 0, 0, 0)
		if errno != syscall.EPERM {
			fmt.Printf("ESCAPED:clone errno=%v\n", errno)
			os.Exit(2)
		}
		// Attempt clone3 (435 on both amd64 & arm64) -> must return ENOSYS
		var argsBuf [88]byte
		_, _, e3 := syscall.Syscall(435, uintptr(unsafe.Pointer(&argsBuf[0])), uintptr(len(argsBuf)), 0)
		if e3 != syscall.ENOSYS {
			fmt.Printf("ESCAPED:clone3 errno=%v\n", e3)
			os.Exit(2)
		}
		// Attempt fsopen("tmpfs", 0) (430 on both amd64 & arm64) -> must return EPERM
		fsName := []byte("tmpfs\x00")
		_, _, ef := syscall.Syscall(430, uintptr(unsafe.Pointer(&fsName[0])), 0, 0)
		if ef != syscall.EPERM {
			fmt.Printf("ESCAPED:fsopen errno=%v\n", ef)
			os.Exit(2)
		}
		fmt.Println("OK:CLONE_CLONE3_FSOPEN_BLOCKED")
	case "signal_parent":
		err := syscall.Kill(os.Getppid(), 0)
		if err == nil {
			fmt.Println("ESCAPED:CROSS_DOMAIN_SIGNAL")
			os.Exit(2)
		}
		fmt.Printf("OK:SIGNAL_BLOCKED:%v\n", err)
	case "unix_scope":
		hostAddr := os.Args[2]
		if _, err := net.Dial("unix", hostAddr); err == nil {
			fmt.Println("ESCAPED:HOST_UNIX_SOCK")
			os.Exit(2)
		}
		// In-cage UNIX socket inside allowed RW dir MUST still work
		if len(os.Args) >= 4 {
			inner := filepath.Join(os.Args[3], "in_cage.sock")
			ln, err := net.Listen("unix", inner)
			if err != nil {
				fmt.Printf("FAILED:INNER_LISTEN:%v\n", err)
				os.Exit(2)
			}
			c, err := net.Dial("unix", inner)
			if err != nil {
				_ = ln.Close()
				fmt.Printf("FAILED:INNER_DIAL:%v\n", err)
				os.Exit(2)
			}
			_ = c.Close()
			_ = ln.Close()
		}
		fmt.Println("OK:UNIX_SCOPED")
	case "rlimit_nproc":
		var rl syscall.Rlimit
		if err := syscall.Getrlimit(6, &rl); err != nil {
			fmt.Println("ERR:", err)
			os.Exit(1)
		}
		var core syscall.Rlimit
		if err := syscall.Getrlimit(4, &core); err != nil {
			fmt.Println("ERR:", err)
			os.Exit(1)
		}
		fmt.Printf("NPROC:%d:%d CORE:%d:%d\n", rl.Cur, rl.Max, core.Cur, core.Max)
	case "try_exec":
		err := exec.Command("/bin/echo", "escaped").Run()
		if err == nil {
			fmt.Println("ESCAPED:EXEC_SUCCEEDED")
			os.Exit(2)
		}
		fmt.Printf("OK:EXEC_BLOCKED:%v\n", err)
	}
}
`
	if err := os.WriteFile(probeSrc, []byte(probeCode), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("go", "build", "-o", probeBin, probeSrc).CombinedOutput(); err != nil {
		t.Fatalf("build live probe binary: %v\n%s", err, string(out))
	}

	abi := landlock.ProbeABIVersion()
	// Profile with 2048 MB RLIMIT_AS so Go probe binary starts cleanly.
	profPath := filepath.Join(tmp, "hardened-prof.json")
	profJSON := `{
		"name": "hardened-test",
		"network_mode": "airgap",
		"enable_namespaces": true,
		"block_dangerous_syscalls": true,
		"block_io_uring": true,
		"scrub_environment": true,
		"allowed_env_keys": ["PATH"],
		"read_only_paths": ["/usr", "/lib", "/lib64", "/bin", "/etc/ld.so.cache"],
		"read_write_paths": ["/dev/null", "/dev/zero", "/dev/urandom"],
		"limits": {"max_memory_mb": 2048, "max_cpu_seconds": 15, "max_open_files": 128, "max_processes": 32, "max_file_size_mb": 16}
	}`
	if err := os.WriteFile(profPath, []byte(profJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Capabilities MUST all be 0 (never CAP_SYS_ADMIN inside CLONE_NEWUSER).
	out, err := exec.Command(binPath, "run", "--profile-file", profPath, "--ro", "/proc", "--", probeBin, "caps").CombinedOutput()
	if err != nil {
		t.Fatalf("caps probe failed: %v\n%s", err, string(out))
	}
	for _, want := range []string{"CapEff:\t0000000000000000", "CapPrm:\t0000000000000000", "CapInh:\t0000000000000000", "CapAmb:\t0000000000000000", "NoNewPrivs:\t1"} {
		if !strings.Contains(string(out), want) {
			t.Fatalf("expected %q in cage /proc/self/status, got:\n%s", want, string(out))
		}
	}

	// 2. Non-AF_UNIX sockets (AF_NETLINK, AF_VSOCK, AF_INET, AF_INET6) MUST return EPERM.
	out, err = exec.Command(binPath, "run", "--profile-file", profPath, "--", probeBin, "sockets").CombinedOutput()
	if err != nil || !strings.Contains(string(out), "OK:ALL_NON_UNIX_BLOCKED") {
		t.Fatalf("sockets probe failed: %v\n%s", err, string(out))
	}

	// 3. clone(CLONE_NEWUSER|CLONE_NEWNS), clone3, and fsopen MUST be blocked.
	out, err = exec.Command(binPath, "run", "--profile-file", profPath, "--", probeBin, "clone_and_mount").CombinedOutput()
	if err != nil || !strings.Contains(string(out), "OK:CLONE_CLONE3_FSOPEN_BLOCKED") {
		t.Fatalf("clone_and_mount probe failed: %v\n%s", err, string(out))
	}

	// 4. RLIMIT_NPROC MUST be enforced when namespaces are active.
	attestNproc := filepath.Join(tmp, "nproc-receipt.json")
	out, err = exec.Command(binPath, "run", "--profile-file", profPath, "--attest", attestNproc, "--", probeBin, "rlimit_nproc").CombinedOutput()
	if err != nil {
		t.Fatalf("rlimit_nproc probe failed: %v\n%s", err, string(out))
	}
	rawRec, _ := os.ReadFile(attestNproc)
	var rec sandbox.AttestationReceipt
	_ = json.Unmarshal(rawRec, &rec)
	if rec.NamespacesActive && !strings.Contains(string(out), "NPROC:32:32") {
		t.Fatalf("expected RLIMIT_NPROC=32 inside userns, got: %s", string(out))
	}
	if !strings.Contains(string(out), "CORE:0:0") {
		t.Fatalf("expected RLIMIT_CORE=0 inside cage, got: %s", string(out))
	}

	// 4b. Verify tight MaxOpenFiles=12 works cleanly (RLIMITs applied AFTER Landlock+seccomp setup).
	tightFDProf := filepath.Join(tmp, "tight-fd.json")
	tightFDJSON := strings.Replace(profJSON, `"max_open_files": 128`, `"max_open_files": 12`, 1)
	if err := os.WriteFile(tightFDProf, []byte(tightFDJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(binPath, "run", "--profile-file", tightFDProf, "--", "/bin/echo", "tight-fd-ok").CombinedOutput(); err != nil || strings.TrimSpace(string(out)) != "tight-fd-ok" {
		t.Fatalf("tight MaxOpenFiles=12 failed: %v\n%s", err, string(out))
	}

	// 5. Landlock ABI v6+: cross-domain signal AND abstract UNIX socket isolation (even without namespaces!).
	if abi >= 6 {
		noNSProf := filepath.Join(tmp, "no-ns-prof.json")
		noNSJSON := strings.Replace(profJSON, `"enable_namespaces": true`, `"enable_namespaces": false`, 1)
		if err := os.WriteFile(noNSProf, []byte(noNSJSON), 0o600); err != nil {
			t.Fatal(err)
		}
		out, err = exec.Command(binPath, "run", "--profile-file", noNSProf, "--", probeBin, "signal_parent").CombinedOutput()
		if err != nil || !strings.Contains(string(out), "OK:SIGNAL_BLOCKED") {
			t.Fatalf("ABI v%d cross-domain signal probe failed: %v\n%s", abi, err, string(out))
		}

		// Create host abstract UNIX socket outside cage and verify cage cannot connect.
		abstractAddr := "@agentcage_test_scope_" + filepath.Base(tmp)
		aln, err := net.Listen("unix", abstractAddr)
		if err != nil {
			t.Fatalf("listen abstract unix: %v", err)
		}
		defer aln.Close()
		out, err = exec.Command(binPath, "run", "--profile-file", noNSProf, "--", probeBin, "unix_scope", abstractAddr).CombinedOutput()
		if err != nil || !strings.Contains(string(out), "OK:UNIX_SCOPED") {
			t.Fatalf("ABI v%d abstract UNIX socket isolation failed: %v\n%s", abi, err, string(out))
		}
	}

	// 6. Landlock ABI v9+: host pathname UNIX socket blocked even inside allowed --rw dir, while in-cage UNIX sockets work.
	if abi >= 9 {
		sockDir := filepath.Join(tmp, "sockdir")
		if err := os.MkdirAll(sockDir, 0o700); err != nil {
			t.Fatal(err)
		}
		hostSock := filepath.Join(sockDir, "host.sock")
		pln, err := net.Listen("unix", hostSock)
		if err != nil {
			t.Fatalf("listen pathname unix: %v", err)
		}
		defer pln.Close()
		out, err = exec.Command(binPath, "run", "--profile-file", profPath, "--rw", sockDir, "--", probeBin, "unix_scope", hostSock, sockDir).CombinedOutput()
		if err != nil || !strings.Contains(string(out), "OK:UNIX_SCOPED") {
			t.Fatalf("ABI v%d pathname UNIX socket scoping failed: %v\n%s", abi, err, string(out))
		}
	}

	// 7. BlockExecAfterInit MUST prevent spawning child executables (/bin/echo).
	noExecProf := filepath.Join(tmp, "no-exec-prof.json")
	noExecJSON := strings.Replace(profJSON, `"block_io_uring": true,`, `"block_io_uring": true, "block_exec_after_init": true,`, 1)
	if err := os.WriteFile(noExecProf, []byte(noExecJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err = exec.Command(binPath, "run", "--profile-file", noExecProf, "--", probeBin, "try_exec").CombinedOutput()
	if err != nil || !strings.Contains(string(out), "OK:EXEC_BLOCKED") {
		t.Fatalf("BlockExecAfterInit probe failed: %v\n%s", err, string(out))
	}
}

func TestCLISafetyAndEdgeCases(t *testing.T) {
	tmp := t.TempDir()
	binPath := filepath.Join(tmp, "agentcage")
	if out, err := exec.Command("go", "build", "-o", binPath, "../../cmd/agentcage").CombinedOutput(); err != nil {
		t.Fatalf("build agentcage: %v\n%s", err, string(out))
	}

	// 1. Relative --ro path must resolve against caller CWD even when --workdir is set elsewhere.
	callerDir := filepath.Join(tmp, "caller")
	dataDir := filepath.Join(callerDir, "rel_data")
	workDir := filepath.Join(tmp, "other_work")
	for _, d := range []string{dataDir, workDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	dataFile := filepath.Join(dataDir, "msg.txt")
	if err := os.WriteFile(dataFile, []byte("relative-ro-ok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	relCmd := exec.Command(binPath, "run", "--profile", "mcp-airgap", "--workdir", workDir, "--ro", "./rel_data", "--ro", workDir, "--", "/bin/cat", dataFile)
	relCmd.Dir = callerDir
	out, err := relCmd.CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "relative-ro-ok" {
		t.Fatalf("relative --ro with --workdir failed: %v\n%s", err, string(out))
	}

	// 2. Init failure (nonexistent --workdir) MUST return error and NEVER write a fake attestation receipt.
	badAttest := filepath.Join(tmp, "should_not_exist.json")
	failCmd := exec.Command(binPath, "run", "--profile", "mcp-airgap", "--workdir", filepath.Join(tmp, "does_not_exist"), "--attest", badAttest, "--", "/bin/echo", "hi")
	if out, err := failCmd.CombinedOutput(); err == nil {
		t.Fatalf("expected error on nonexistent --workdir, got exit 0: %s", string(out))
	}
	if _, err := os.Stat(badAttest); err == nil {
		t.Fatalf("attestation receipt MUST NOT be written when __cage-init fails")
	}

	// 3. bench --iterations 0 MUST exit non-zero cleanly (never panic).
	if out, err := exec.Command(binPath, "bench", "--iterations", "0").CombinedOutput(); err == nil {
		t.Fatalf("expected error on bench --iterations 0, got exit 0: %s", string(out))
	}

	// 4. Invalid network_mode in --profile-file MUST fail closed.
	badProf := filepath.Join(tmp, "bad-net.json")
	if err := os.WriteFile(badProf, []byte(`{"name":"bad","network_mode":"none"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(binPath, "run", "--profile-file", badProf, "--", "/bin/echo", "hi").CombinedOutput(); err == nil {
		t.Fatalf("expected invalid network_mode to fail closed, got exit 0: %s", string(out))
	}

	// 5. Wall-clock --timeout MUST kill sleeping process cleanly without writing an attestation receipt.
	timeoutAttest := filepath.Join(tmp, "timeout_receipt.json")
	tOut, tErr := exec.Command(binPath, "run", "--profile", "mcp-airgap", "--timeout", "200ms", "--attest", timeoutAttest, "--", "/bin/sleep", "10").CombinedOutput()
	if tErr == nil {
		t.Fatalf("expected --timeout 200ms to abort /bin/sleep 10, got exit 0: %s", string(tOut))
	}
	if _, err := os.Stat(timeoutAttest); err == nil {
		t.Fatalf("attestation receipt MUST NOT be written on timeout abort")
	}

	// 6. verify-attest MUST accept a genuine receipt and reject a tampered receipt.
	goodAttest := filepath.Join(tmp, "verify_good.json")
	if out, err := exec.Command(binPath, "run", "--profile", "mcp-airgap", "--attest", goodAttest, "--", "/bin/echo", "verified").CombinedOutput(); err != nil {
		t.Fatalf("run for verify-attest failed: %v\n%s", err, string(out))
	}
	if out, err := exec.Command(binPath, "verify-attest", goodAttest).CombinedOutput(); err != nil || !strings.Contains(string(out), "VALID receipt_sha256=") {
		t.Fatalf("verify-attest failed on valid receipt: %v\n%s", err, string(out))
	}
	rawGood, err := os.ReadFile(goodAttest)
	if err != nil {
		t.Fatal(err)
	}
	tamperedPath := filepath.Join(tmp, "verify_tampered.json")
	tampered := strings.Replace(string(rawGood), `"airgap"`, `"allow"`, 1)
	if err := os.WriteFile(tamperedPath, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(binPath, "verify-attest", tamperedPath).CombinedOutput(); err == nil {
		t.Fatalf("verify-attest MUST reject tampered receipt, got exit 0: %s", string(out))
	}
}
