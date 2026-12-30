//go:build linux

package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/jdishongh3/agentcage/internal/landlock"
	"github.com/jdishongh3/agentcage/internal/profile"
	"github.com/jdishongh3/agentcage/internal/report"
	"github.com/jdishongh3/agentcage/internal/sandbox"
	"github.com/jdishongh3/agentcage/internal/seccomp"
	"github.com/jdishongh3/agentcage/internal/selftest"
)

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(0)
	}

	switch os.Args[1] {
	case "__cage-init":
		if err := sandbox.ExecInit(); err != nil {
			fmt.Fprintf(os.Stderr, "agentcage __cage-init error: %v\n", err)
			os.Exit(126)
		}
		os.Exit(0)

	case "__probe":
		os.Exit(selftest.ExecProbe(os.Args[2:]))

	case "run":
		os.Exit(cmdRun(os.Args[2:]))

	case "selftest":
		os.Exit(cmdSelftest(os.Args[2:]))

	case "inspect-bpf":
		os.Exit(cmdInspectBPF(os.Args[2:]))

	case "bench":
		os.Exit(cmdBench(os.Args[2:]))

	case "profiles":
		cmdProfiles()
		os.Exit(0)

	case "verify-attest":
		os.Exit(cmdVerifyAttest(os.Args[2:]))

	default:
		printUsage()
		os.Exit(2)
	}
}

func printUsage() {
	fmt.Println(`agentcage — Unprivileged Linux Kernel Sandbox for AI Coding Agents & MCP Servers
Zero-dependency Go binary enforcing Landlock LSM + compiled seccomp-BPF + Linux Namespaces + RLIMITs.

Commands:
  run            Execute any MCP server or command inside the kernel cage
                 Example: agentcage run --profile mcp-airgap --ro /workspace --rw /tmp/out -- python3 server.py
  selftest       Execute all 9 live Linux kernel breakout probes inside real caged child processes
  inspect-bpf    Compile and disassemble the classic seccomp-BPF bytecode for a profile
  bench          Measure BPF bytecode compilation (ns) and live caged spawn latency (ms)
  profiles       List built-in containment profiles and probe host Landlock LSM ABI
  verify-attest  Cryptographically verify a JSON Attestation Receipt emitted by --attest`)
}

func resolveProfile(name, file string) (profile.Profile, error) {
	if file != "" {
		return profile.LoadFile(file)
	}
	return profile.Builtin(name)
}

func cmdRun(args []string) int {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	profName := fs.String("profile", "mcp-airgap", "Built-in profile: mcp-airgap, coding-agent, untrusted-parser")
	profFile := fs.String("profile-file", "", "Custom JSON profile file")
	attestOut := fs.String("attest", "", "Write cryptographic JSON Attestation Receipt to path")
	workDir := fs.String("workdir", "", "Working directory inside cage")
	allowNet := fs.Bool("allow-net", false, "Override profile to allow IP networking")
	timeout := fs.Duration("timeout", 0, "Optional wall-clock timeout (e.g. 30s; 0 = unlimited)")
	var roPaths, rwPaths, envAllow multiFlag
	fs.Var(&roPaths, "ro", "Additional read-only path (repeatable)")
	fs.Var(&rwPaths, "rw", "Additional read-write path (repeatable)")
	fs.Var(&envAllow, "env-allow", "Additional env var name to preserve (repeatable)")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	cmdArgs := fs.Args()
	if len(cmdArgs) > 0 && cmdArgs[0] == "--" {
		cmdArgs = cmdArgs[1:]
	}
	if len(cmdArgs) == 0 {
		fmt.Fprintln(os.Stderr, "error: specify a command after `--`, e.g. agentcage run -- /bin/echo hi")
		return 2
	}

	p, err := resolveProfile(*profName, *profFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}
	if *allowNet {
		p.NetworkMode = "allow"
	}

	rec, err := sandbox.Run(sandbox.RunConfig{
		Profile:       p,
		Command:       cmdArgs,
		WorkDir:       *workDir,
		ExtraROPaths:  roPaths,
		ExtraRWPaths:  rwPaths,
		ExtraEnvAllow: envAllow,
		Timeout:       *timeout,
		Stdin:         os.Stdin,
		Stdout:        os.Stdout,
		Stderr:        os.Stderr,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "agentcage error: %v\n", err)
		return 1
	}

	if *attestOut != "" {
		raw, err := json.MarshalIndent(rec, "", "  ")
		if err != nil {
			fmt.Fprintf(os.Stderr, "marshal attestation receipt error: %v\n", err)
			return 1
		}
		if err := writeFileAtomic(*attestOut, append(raw, '\n'), 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "write attestation receipt error: %v\n", err)
			return 1
		}
	}
	return rec.ExitCode
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if info, err := os.Stat(path); err == nil && !info.Mode().IsRegular() {
		return os.WriteFile(path, data, perm)
	}
	tmp, err := os.CreateTemp(dir, ".agentcage-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func cmdVerifyAttest(args []string) int {
	if len(args) != 1 {
		fmt.Fprintln(os.Stderr, "usage: agentcage verify-attest <receipt.json>")
		return 2
	}
	raw, err := os.ReadFile(args[0])
	if err != nil {
		fmt.Fprintf(os.Stderr, "read attestation receipt error: %v\n", err)
		return 1
	}
	var rec sandbox.AttestationReceipt
	if err := json.Unmarshal(raw, &rec); err != nil {
		fmt.Fprintf(os.Stderr, "parse attestation receipt error: %v\n", err)
		return 1
	}
	if err := rec.Verify(); err != nil {
		fmt.Fprintf(os.Stderr, "INVALID attestation receipt: %v\n", err)
		return 2
	}
	fmt.Printf("VALID receipt_sha256=%s profile=%s landlock_abi=v%d seccomp_insns=%d exit_code=%d\n",
		rec.ReceiptSHA256, rec.ProfileName, rec.LandlockABI, rec.SeccompInsns, rec.ExitCode)
	return 0
}

func cmdSelftest(args []string) int {
	fs := flag.NewFlagSet("selftest", flag.ExitOnError)
	reportOut := fs.String("report", "", "Write interactive HTML/SVG kernel containment report to path")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	rep, err := selftest.RunSuite()
	if err != nil {
		fmt.Fprintf(os.Stderr, "selftest error: %v\n", err)
		return 1
	}
	if *reportOut != "" {
		if err := report.WriteHTML(rep, *reportOut); err != nil {
			fmt.Fprintf(os.Stderr, "write report error: %v\n", err)
			return 1
		}
	}
	raw, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "marshal selftest report error: %v\n", err)
		return 1
	}
	fmt.Println(string(raw))
	if !rep.AllContained {
		return 2
	}
	return 0
}

func cmdInspectBPF(args []string) int {
	fs := flag.NewFlagSet("inspect-bpf", flag.ExitOnError)
	profName := fs.String("profile", "mcp-airgap", "Built-in profile name")
	profFile := fs.String("profile-file", "", "Custom JSON profile file")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	p, err := resolveProfile(*profName, *profFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}
	if err := p.NormalizeAndValidate(); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}
	prog := seccomp.Compile(seccomp.CompileOptions{
		BlockIPNetworking:      p.NetworkMode == "airgap",
		BlockDangerousSyscalls: p.BlockDangerousSyscalls,
		BlockIOUring:           p.BlockIOUring,
		BlockExecAfterInit:     p.BlockExecAfterInit,
	})
	fmt.Print(prog.Disassemble())
	return 0
}

func cmdBench(args []string) int {
	fs := flag.NewFlagSet("bench", flag.ExitOnError)
	iters := fs.Int("iterations", 1000, "BPF compile + VM simulate iterations")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *iters <= 0 {
		fmt.Fprintln(os.Stderr, "error: --iterations must be >= 1")
		return 2
	}

	compileNS := make([]int64, *iters)
	for i := 0; i < *iters; i++ {
		t0 := time.Now()
		prog := seccomp.Compile(seccomp.CompileOptions{
			BlockIPNetworking:      true,
			BlockDangerousSyscalls: true,
			BlockIOUring:           true,
		})
		_, _, _ = prog.Simulate(seccomp.AuditArchNative, seccomp.SysSocket, 2)
		compileNS[i] = time.Since(t0).Nanoseconds()
	}
	sort.Slice(compileNS, func(i, j int) bool { return compileNS[i] < compileNS[j] })

	// Measure 10 real Linux kernel-caged child process spawns
	selfExe, err := os.Executable()
	if err != nil {
		fmt.Fprintf(os.Stderr, "bench error: %v\n", err)
		return 1
	}
	p, err := profile.Builtin("mcp-airgap")
	if err != nil {
		fmt.Fprintf(os.Stderr, "bench error: %v\n", err)
		return 1
	}
	p.Limits.MaxMemoryMB = 2048
	spawnMS := make([]float64, 0, 10)
	for i := 0; i < 10; i++ {
		_, _, rec, err := sandbox.RunCaptured(sandbox.RunConfig{
			Profile: p,
			Command: []string{selfExe, "__probe", "syscall_ptrace"},
		})
		if err != nil || rec == nil {
			fmt.Fprintf(os.Stderr, "bench spawn %d failed: %v\n", i, err)
			return 1
		}
		spawnMS = append(spawnMS, rec.DurationMS)
	}
	sort.Float64s(spawnMS)

	p95Idx := ((*iters - 1) * 95) / 100
	out := map[string]any{
		"bpf_compile_iterations":        *iters,
		"bpf_compile_plus_sim_p50_us":   float64(compileNS[*iters/2]) / 1000.0,
		"bpf_compile_plus_sim_p95_us":   float64(compileNS[p95Idx]) / 1000.0,
		"live_kernel_cage_spawn_p50_ms": spawnMS[len(spawnMS)/2],
		"landlock_abi":                  landlock.ProbeABIVersion(),
		"arch":                          seccomp.ArchName,
	}
	raw, _ := json.MarshalIndent(out, "", "  ")
	fmt.Println(string(raw))
	return 0
}

func cmdProfiles() {
	out := map[string]any{
		"host_landlock_abi": landlock.ProbeABIVersion(),
		"arch":              seccomp.ArchName,
		"builtin_profiles":  []string{"mcp-airgap", "coding-agent", "untrusted-parser"},
	}
	raw, _ := json.MarshalIndent(out, "", "  ")
	fmt.Println(string(raw))
}
