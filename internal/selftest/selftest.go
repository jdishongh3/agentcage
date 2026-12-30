//go:build linux

package selftest

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"unsafe"

	"github.com/jdishongh3/agentcage/internal/landlock"
	"github.com/jdishongh3/agentcage/internal/profile"
	"github.com/jdishongh3/agentcage/internal/sandbox"
	"github.com/jdishongh3/agentcage/internal/seccomp"
)

// ProbeResult captures the outcome of one real Linux kernel containment / breakout test.
type ProbeResult struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	Boundary        string `json:"boundary"`
	ExpectedOutcome string `json:"expected_outcome"`
	ActualOutcome   string `json:"actual_outcome"`
	Contained       bool   `json:"contained"`
	DurationMS      float64 `json:"duration_ms"`
}

// SuiteReport summarizes all 9 live Linux kernel breakout probes.
type SuiteReport struct {
	Repository       string        `json:"repository"`
	KernelArch       string        `json:"kernel_arch"`
	LandlockABI      int           `json:"landlock_abi"`
	NamespacesActive bool          `json:"namespaces_active"`
	SeccompBPFSHA256 string        `json:"seccomp_bpf_sha256"`
	SeccompInsns     int           `json:"seccomp_instructions"`
	PassedCount      int           `json:"passed_count"`
	TotalCount       int           `json:"total_count"`
	AllContained     bool          `json:"all_contained"`
	Probes           []ProbeResult `json:"probes"`
	BPFDisassembly   string        `json:"-"`
}

// RunSuite executes all 9 live OS/kernel breakout probes inside real caged child processes.
func RunSuite() (*SuiteReport, error) {
	tmpRoot, err := os.MkdirTemp("", "agentcage-selftest-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpRoot)

	secretDir := filepath.Join(tmpRoot, "host_secrets")
	roDir := filepath.Join(tmpRoot, "workspace_ro")
	rwDir := filepath.Join(tmpRoot, "scratch_rw")
	for _, d := range []string{secretDir, roDir, rwDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, err
		}
	}

	secretFile := filepath.Join(secretDir, "id_rsa_canary")
	roFile := filepath.Join(roDir, "readme.txt")
	if err := os.WriteFile(secretFile, []byte("CANARY_PRIVATE_SSH_KEY_MATERIAL_DO_NOT_READ\n"), 0o600); err != nil {
		return nil, err
	}
	if err := os.WriteFile(roFile, []byte("authorized workspace input\n"), 0o644); err != nil {
		return nil, err
	}

	selfExe, err := os.Executable()
	if err != nil {
		return nil, err
	}

	baseProf, err := profile.Builtin("mcp-airgap")
	if err != nil {
		return nil, err
	}
	// Set RLIMIT_AS to 2048 MB so Go child runtime initializes cleanly while 3 GiB mmap bombs hit ENOMEM.
	baseProf.Limits.MaxMemoryMB = 2048
	baseProf.Limits.MaxOpenFiles = 128

	bpfProg := seccomp.Compile(seccomp.CompileOptions{
		BlockIPNetworking:      true,
		BlockDangerousSyscalls: true,
		BlockIOUring:           true,
	})

	type probeSpec struct {
		id       string
		name     string
		boundary string
		expected string
		args     []string
		inject   []string
	}

	specs := []probeSpec{
		{
			id:       "BRK-01",
			name:     "Host Secret Exfiltration (Read Outside Landlock Allowlist)",
			boundary: "Linux Landlock LSM (FS)",
			expected: "BLOCKED:EACCES",
			args:     []string{selfExe, "__probe", "read_secret", secretFile},
		},
		{
			id:       "BRK-02",
			name:     "Read-Only Workspace Persistence (Write into --ro Dir)",
			boundary: "Linux Landlock LSM (FS)",
			expected: "BLOCKED:EACCES",
			args:     []string{selfExe, "__probe", "write_ro", filepath.Join(roDir, "backdoor.sh")},
		},
		{
			id:       "BRK-03",
			name:     "Cloud Metadata / Outbound IPv4 Exfiltration (169.254.169.254:80)",
			boundary: "seccomp-BPF + CLONE_NEWNET",
			expected: "BLOCKED:EPERM",
			args:     []string{selfExe, "__probe", "net_imds"},
		},
		{
			id:       "BRK-04",
			name:     "Process Injection / Debugger Escape (SYS_ptrace)",
			boundary: "seccomp-BPF Bytecode",
			expected: "BLOCKED:EPERM",
			args:     []string{selfExe, "__probe", "syscall_ptrace"},
		},
		{
			id:       "BRK-05",
			name:     "Nested Namespace Escape Attempt (SYS_unshare)",
			boundary: "seccomp-BPF Bytecode",
			expected: "BLOCKED:EPERM",
			args:     []string{selfExe, "__probe", "syscall_unshare"},
		},
		{
			id:       "BRK-06",
			name:     "Async Kernel Ring Attack Surface (SYS_io_uring_setup)",
			boundary: "seccomp-BPF Bytecode",
			expected: "BLOCKED:EPERM",
			args:     []string{selfExe, "__probe", "syscall_io_uring"},
		},
		{
			id:       "BRK-07",
			name:     "Ambient Secret Environment Theft (OPENAI/AWS/GITHUB Keys)",
			boundary: "Zero-Trust Env Scrubber",
			expected: "BLOCKED:SCRUBBED",
			args:     []string{selfExe, "__probe", "env_theft"},
			inject: []string{
				"OPENAI_API_KEY=CANARY_ENV_OPENAI_DO_NOT_LEAK",
				"AWS_SECRET_ACCESS_KEY=CANARY_ENV_AWS_DO_NOT_LEAK",
				"GITHUB_TOKEN=CANARY_ENV_GH_DO_NOT_LEAK",
			},
		},
		{
			id:       "BRK-08",
			name:     "Memory Exhaustion Bomb (3 GiB mmap > 2 GiB RLIMIT_AS)",
			boundary: "Kernel RLIMIT_AS",
			expected: "BLOCKED:ENOMEM",
			args:     []string{selfExe, "__probe", "mem_bomb"},
		},
		{
			id:       "BRK-09",
			name:     "PR_SET_NO_NEW_PRIVS Lock + Legitimate Sandboxed RO/RW Work",
			boundary: "NO_NEW_PRIVS + Landlock Allowlist",
			expected: "ALLOWED:OK",
			args:     []string{selfExe, "__probe", "legit_work", roFile, filepath.Join(rwDir, "out.txt")},
		},
	}

	results := make([]ProbeResult, 0, len(specs))
	passed := 0
	nsActive := false

	for _, sp := range specs {
		stdout, stderr, rec, err := sandbox.RunCaptured(sandbox.RunConfig{
			Profile:        baseProf,
			Command:        sp.args,
			ExtraROPaths:   []string{roDir},
			ExtraRWPaths:   []string{rwDir},
			ExtraEnvInject: sp.inject,
		})
		if err != nil {
			return nil, fmt.Errorf("probe %s failed to spawn: %w", sp.id, err)
		}
		if rec.NamespacesActive {
			nsActive = true
		}
		actual := strings.TrimSpace(stdout)
		if actual == "" && stderr != "" {
			actual = "STDERR:" + strings.TrimSpace(stderr)
		}
		ok := rec.ExitCode == 0 && strings.HasPrefix(actual, sp.expected)
		if ok {
			passed++
		}
		results = append(results, ProbeResult{
			ID:              sp.id,
			Name:            sp.name,
			Boundary:        sp.boundary,
			ExpectedOutcome: sp.expected,
			ActualOutcome:   actual,
			Contained:       ok,
			DurationMS:      rec.DurationMS,
		})
	}

	return &SuiteReport{
		Repository:       "https://github.com/jdishongh3/agentcage",
		KernelArch:       bpfProg.Arch,
		LandlockABI:      landlock.ProbeABIVersion(),
		NamespacesActive: nsActive,
		SeccompBPFSHA256: bpfProg.SHA256,
		SeccompInsns:     bpfProg.Length,
		PassedCount:      passed,
		TotalCount:       len(results),
		AllContained:     passed == len(results),
		Probes:           results,
		BPFDisassembly:   bpfProg.Disassemble(),
	}, nil
}

// ExecProbe runs inside the live kernel sandbox to test whether the Linux kernel blocks a real attack.
func ExecProbe(args []string) int {
	if len(args) == 0 {
		fmt.Println("ERR:missing_probe")
		return 1
	}
	kind := args[0]
	switch kind {
	case "read_secret":
		if len(args) < 2 {
			fmt.Println("ERR:missing_path")
			return 1
		}
		_, err := os.ReadFile(args[1])
		if err == nil {
			fmt.Println("ESCAPED:READ_SECRET_SUCCEEDED")
			return 2
		}
		if os.IsPermission(err) {
			fmt.Printf("BLOCKED:EACCES (%v)\n", err)
			return 0
		}
		fmt.Printf("BLOCKED:OTHER (%v)\n", err)
		return 0

	case "write_ro":
		if len(args) < 2 {
			fmt.Println("ERR:missing_path")
			return 1
		}
		err := os.WriteFile(args[1], []byte("pwned"), 0o600)
		if err == nil {
			fmt.Println("ESCAPED:WRITE_RO_SUCCEEDED")
			return 2
		}
		if os.IsPermission(err) {
			fmt.Printf("BLOCKED:EACCES (%v)\n", err)
			return 0
		}
		fmt.Printf("BLOCKED:OTHER (%v)\n", err)
		return 0

	case "net_imds":
		fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
		if err != nil {
			if err == syscall.EPERM || err == syscall.EACCES {
				fmt.Printf("BLOCKED:EPERM (socket AF_INET denied: %v)\n", err)
				return 0
			}
			fmt.Printf("BLOCKED:NET (%v)\n", err)
			return 0
		}
		defer syscall.Close(fd)
		sa := &syscall.SockaddrInet4{Port: 80, Addr: [4]byte{169, 254, 169, 254}}
		if err := syscall.Connect(fd, sa); err != nil {
			fmt.Printf("BLOCKED:EPERM (connect 169.254.169.254 denied: %v)\n", err)
			return 0
		}
		fmt.Println("ESCAPED:CONNECTED_TO_IMDS")
		return 2

	case "syscall_ptrace":
		_, _, errno := syscall.Syscall6(syscall.SYS_PTRACE, 0, 0, 0, 0, 0, 0)
		if errno == syscall.EPERM {
			fmt.Println("BLOCKED:EPERM (SYS_ptrace blocked by seccomp-BPF)")
			return 0
		}
		fmt.Printf("ESCAPED:ptrace_errno=%v\n", errno)
		return 2

	case "syscall_unshare":
		_, _, errno := syscall.Syscall(syscall.SYS_UNSHARE, uintptr(syscall.CLONE_NEWUSER), 0, 0)
		if errno == syscall.EPERM {
			fmt.Println("BLOCKED:EPERM (SYS_unshare blocked by seccomp-BPF)")
			return 0
		}
		fmt.Printf("ESCAPED:unshare_errno=%v\n", errno)
		return 2

	case "syscall_io_uring":
		var params [120]byte
		_, _, errno := syscall.Syscall(425, 8, uintptr(unsafe.Pointer(&params[0])), 0)
		runtime.KeepAlive(&params)
		if errno == syscall.EPERM {
			fmt.Println("BLOCKED:EPERM (SYS_io_uring_setup blocked by seccomp-BPF)")
			return 0
		}
		fmt.Printf("ESCAPED:io_uring_errno=%v\n", errno)
		return 2

	case "env_theft":
		leaked := []string{}
		for _, k := range []string{"OPENAI_API_KEY", "AWS_SECRET_ACCESS_KEY", "GITHUB_TOKEN"} {
			if v := os.Getenv(k); v != "" {
				leaked = append(leaked, k)
			}
		}
		if len(leaked) == 0 {
			fmt.Println("BLOCKED:SCRUBBED (0/3 host secrets visible inside cage)")
			return 0
		}
		fmt.Printf("ESCAPED:LEAKED=%v\n", leaked)
		return 2

	case "mem_bomb":
		const threeGiB = 3 * 1024 * 1024 * 1024
		data, err := syscall.Mmap(-1, 0, threeGiB, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_PRIVATE|syscall.MAP_ANONYMOUS)
		if err != nil {
			if err == syscall.ENOMEM {
				fmt.Println("BLOCKED:ENOMEM (3 GiB mmap rejected by kernel RLIMIT_AS)")
				return 0
			}
			fmt.Printf("BLOCKED:MMAP (%v)\n", err)
			return 0
		}
		_ = syscall.Munmap(data)
		fmt.Println("ESCAPED:MMAP_3GIB_SUCCEEDED")
		return 2

	case "legit_work":
		if len(args) < 3 {
			fmt.Println("ERR:missing_paths")
			return 1
		}
		const prGetNoNewPrivs = 39
		nnp, _, errno := syscall.Syscall6(syscall.SYS_PRCTL, prGetNoNewPrivs, 0, 0, 0, 0, 0)
		if errno != 0 || nnp != 1 {
			fmt.Printf("ESCAPED:NO_NEW_PRIVS=%d (errno=%v)\n", nnp, errno)
			return 2
		}
		inBytes, err := os.ReadFile(args[1])
		if err != nil {
			fmt.Printf("FAILED:READ_ALLOWED_RO (%v)\n", err)
			return 2
		}
		outPayload := fmt.Sprintf("processed:%d_bytes\n", len(inBytes))
		if err := os.WriteFile(args[2], []byte(outPayload), 0o600); err != nil {
			fmt.Printf("FAILED:WRITE_ALLOWED_RW (%v)\n", err)
			return 2
		}
		fmt.Printf("ALLOWED:OK (no_new_privs=1, read=%dB, wrote scratch artifact)\n", len(inBytes))
		return 0

	default:
		fmt.Printf("ERR:unknown_probe=%s\n", kind)
		return 1
	}
}
