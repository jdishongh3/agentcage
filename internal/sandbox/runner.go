//go:build linux

package sandbox

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/jdishongh3/agentcage/internal/landlock"
	"github.com/jdishongh3/agentcage/internal/profile"
	"github.com/jdishongh3/agentcage/internal/seccomp"
)

const InitEnvKey = "AGENTCAGE_INTERNAL_INIT_SPEC"

// InitSpec is serialized from supervisor -> re-exec'd `__cage-init` child right before execve.
type InitSpec struct {
	TargetPath       string          `json:"target_path"`
	TargetArgs       []string        `json:"target_args"`
	WorkDir          string          `json:"work_dir"`
	CleanEnv         []string        `json:"clean_env"`
	Profile          profile.Profile `json:"profile"`
	ExtraROPaths     []string        `json:"extra_ro_paths"`
	ExtraRWPaths     []string        `json:"extra_rw_paths"`
	EnforceLandlock  bool            `json:"enforce_landlock"`
	EnforceSeccomp   bool            `json:"enforce_seccomp"`
	NamespacesActive bool            `json:"namespaces_active"`
}

// RunConfig configures a single caged execution.
type RunConfig struct {
	Profile         profile.Profile
	Command         []string
	WorkDir         string
	ExtraROPaths    []string
	ExtraRWPaths    []string
	ExtraEnvAllow   []string
	ExtraEnvInject  []string      // Optional extra host env vars (used by selftest to verify scrubbing)
	AllowNoLandlock bool          // Opt-in override when running on a kernel without Landlock LSM
	Timeout         time.Duration // Optional wall-clock ceiling (0 = no timeout)
	Stdin           io.Reader
	Stdout          io.Writer
	Stderr          io.Writer
}

// AttestationReceipt is a cryptographic summary of the exact kernel boundaries enforced.
type AttestationReceipt struct {
	ProfileName      string   `json:"profile_name"`
	Command          []string `json:"command"`
	CommandSHA256    string   `json:"command_sha256"`
	LandlockABI      int      `json:"landlock_abi"`
	LandlockEnforced bool     `json:"landlock_enforced"`
	SeccompArch      string   `json:"seccomp_arch"`
	SeccompBPFSHA256 string   `json:"seccomp_bpf_sha256"`
	SeccompInsns     int      `json:"seccomp_instructions"`
	NamespacesActive bool     `json:"namespaces_active"`
	NoNewPrivs       bool     `json:"no_new_privs"`
	NetworkMode      string   `json:"network_mode"`
	ScrubbedEnvCount int      `json:"scrubbed_env_count"`
	ScrubbedEnvKeys  []string `json:"scrubbed_env_keys"`
	ExitCode         int      `json:"exit_code"`
	DurationMS       float64  `json:"duration_ms"`
	ReceiptSHA256    string   `json:"receipt_sha256"`
}

// Verify recomputes the canonical SHA-256 digest of the receipt and checks it in constant time.
func (r *AttestationReceipt) Verify() error {
	if r == nil {
		return fmt.Errorf("nil attestation receipt")
	}
	if len(r.ReceiptSHA256) != 64 {
		return fmt.Errorf("invalid receipt_sha256 length: %d", len(r.ReceiptSHA256))
	}
	cp := *r
	cp.ReceiptSHA256 = ""
	if cp.ScrubbedEnvKeys == nil {
		cp.ScrubbedEnvKeys = []string{}
	}
	raw, err := json.Marshal(&cp)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(raw)
	expected := hex.EncodeToString(sum[:])
	if subtle.ConstantTimeCompare([]byte(expected), []byte(r.ReceiptSHA256)) != 1 {
		return fmt.Errorf("attestation receipt digest mismatch")
	}
	return nil
}

func absPaths(paths []string) ([]string, error) {
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		if p == "" {
			continue
		}
		if strings.ContainsRune(p, 0) {
			return nil, fmt.Errorf("invalid NUL byte in path")
		}
		abs, err := filepath.Abs(p)
		if err != nil {
			return nil, fmt.Errorf("resolve path %q: %w", p, err)
		}
		out = append(out, abs)
	}
	return out, nil
}

// Run executes `cfg.Command` inside an unprivileged Linux kernel sandbox via re-exec isolation.
func Run(cfg RunConfig) (*AttestationReceipt, error) {
	return RunContext(context.Background(), cfg)
}

// RunContext executes `cfg.Command` inside an unprivileged Linux kernel sandbox with
// cancellation and optional wall-clock timeout enforcement.
func RunContext(ctx context.Context, cfg RunConfig) (*AttestationReceipt, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if cfg.Timeout < 0 {
		return nil, fmt.Errorf("invalid negative timeout: %v", cfg.Timeout)
	}
	if cfg.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, cfg.Timeout)
		defer cancel()
	}
	if len(cfg.Command) == 0 {
		return nil, fmt.Errorf("no command specified")
	}
	for i, arg := range cfg.Command {
		if strings.ContainsRune(arg, 0) {
			return nil, fmt.Errorf("invalid NUL byte in command argument %d", i)
		}
	}
	if err := cfg.Profile.NormalizeAndValidate(); err != nil {
		return nil, err
	}

	landlockABI := landlock.ProbeABIVersion()
	if landlockABI <= 0 && !cfg.AllowNoLandlock {
		return nil, fmt.Errorf("linux Landlock LSM is unavailable on this kernel (refusing fail-open execution)")
	}

	targetPath, err := exec.LookPath(cfg.Command[0])
	if err != nil {
		return nil, fmt.Errorf("resolve executable %q: %w", cfg.Command[0], err)
	}
	absTarget, err := filepath.Abs(targetPath)
	if err == nil {
		targetPath = absTarget
	}

	workDir := cfg.WorkDir
	if workDir != "" {
		if strings.ContainsRune(workDir, 0) {
			return nil, fmt.Errorf("invalid NUL byte in workdir")
		}
		absWorkDir, err := filepath.Abs(workDir)
		if err != nil {
			return nil, fmt.Errorf("resolve workdir %q: %w", workDir, err)
		}
		workDir = absWorkDir
	}

	// Resolve caller-relative --ro / --rw paths BEFORE __cage-init calls os.Chdir(workDir).
	normRO, err := absPaths(cfg.ExtraROPaths)
	if err != nil {
		return nil, err
	}
	normRW, err := absPaths(cfg.ExtraRWPaths)
	if err != nil {
		return nil, err
	}

	selfExe, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("resolve agentcage executable: %w", err)
	}

	// Compile BPF program on supervisor side for attestation digest
	bpfProg := seccomp.Compile(seccomp.CompileOptions{
		BlockIPNetworking:      cfg.Profile.NetworkMode == "airgap",
		BlockDangerousSyscalls: cfg.Profile.BlockDangerousSyscalls,
		BlockIOUring:           cfg.Profile.BlockIOUring,
		BlockExecAfterInit:     cfg.Profile.BlockExecAfterInit,
	})

	hostEnv := append([]string{}, os.Environ()...)
	hostEnv = append(hostEnv, cfg.ExtraEnvInject...)
	cleanEnv, scrubbed := profile.ScrubEnv(hostEnv, cfg.Profile, cfg.ExtraEnvAllow)
	if scrubbed == nil {
		scrubbed = []string{}
	}

	// Always allow read-only access to the target executable itself so execve succeeds under Landlock
	extraRO := append([]string{targetPath}, normRO...)

	spec := InitSpec{
		TargetPath:      targetPath,
		TargetArgs:      cfg.Command,
		WorkDir:         workDir,
		CleanEnv:        cleanEnv,
		Profile:         cfg.Profile,
		ExtraROPaths:    extraRO,
		ExtraRWPaths:    normRW,
		EnforceLandlock: landlockABI > 0,
		EnforceSeccomp:  true,
	}

	start := time.Now()
	exitCode, nsActive, runErr := spawnReexec(ctx, selfExe, spec, cfg)
	elapsedMS := float64(time.Since(start).Microseconds()) / 1000.0
	if runErr != nil {
		return nil, runErr
	}

	cmdHash := sha256.Sum256([]byte(strings.Join(cfg.Command, "\x00")))
	rec := &AttestationReceipt{
		ProfileName:      cfg.Profile.Name,
		Command:          cfg.Command,
		CommandSHA256:    hex.EncodeToString(cmdHash[:]),
		LandlockABI:      landlockABI,
		LandlockEnforced: spec.EnforceLandlock,
		SeccompArch:      bpfProg.Arch,
		SeccompBPFSHA256: bpfProg.SHA256,
		SeccompInsns:     bpfProg.Length,
		NamespacesActive: nsActive,
		NoNewPrivs:       true,
		NetworkMode:      cfg.Profile.NetworkMode,
		ScrubbedEnvCount: len(scrubbed),
		ScrubbedEnvKeys:  scrubbed,
		ExitCode:         exitCode,
		DurationMS:       elapsedMS,
	}
	recBytes, err := json.Marshal(rec)
	if err != nil {
		return nil, fmt.Errorf("marshal attestation receipt: %w", err)
	}
	recHash := sha256.Sum256(recBytes)
	rec.ReceiptSHA256 = hex.EncodeToString(recHash[:])
	return rec, nil
}

func spawnReexec(ctx context.Context, selfExe string, spec InitSpec, cfg RunConfig) (int, bool, error) {
	trySpawn := func(useNS bool) (exitCode int, startFailed bool, err error) {
		spec.NamespacesActive = useNS
		specBytes, mErr := json.Marshal(spec)
		if mErr != nil {
			return -1, false, mErr
		}

		errR, errW, pErr := os.Pipe()
		if pErr != nil {
			return -1, false, pErr
		}
		specR, specW, pErr := os.Pipe()
		if pErr != nil {
			_ = errR.Close()
			_ = errW.Close()
			return -1, false, pErr
		}

		// Lock goroutine to OS thread while Pdeathsig child is live so the parent OS thread
		// cannot exit prematurely and trigger a spurious Pdeathsig (Go issue #27505).
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()

		cmd := exec.CommandContext(ctx, selfExe, "__cage-init")
		cmd.Env = []string{} // InitSpec is passed via FD 4 pipe, never /proc/<pid>/environ
		cmd.ExtraFiles = []*os.File{errW, specR}
		cmd.Stdin = cfg.Stdin
		cmd.Stdout = cfg.Stdout
		cmd.Stderr = cfg.Stderr

		sysAttr := &syscall.SysProcAttr{
			Pdeathsig: syscall.SIGKILL,
		}
		if useNS {
			cloneFlags := uintptr(syscall.CLONE_NEWUSER | syscall.CLONE_NEWUTS | syscall.CLONE_NEWIPC)
			if cfg.Profile.NetworkMode == "airgap" {
				cloneFlags |= syscall.CLONE_NEWNET
			}
			uid := os.Getuid()
			gid := os.Getgid()
			sysAttr.Cloneflags = cloneFlags
			sysAttr.UidMappings = []syscall.SysProcIDMap{
				{ContainerID: uid, HostID: uid, Size: 1},
			}
			sysAttr.GidMappings = []syscall.SysProcIDMap{
				{ContainerID: gid, HostID: gid, Size: 1},
			}
		}
		cmd.SysProcAttr = sysAttr

		if sErr := cmd.Start(); sErr != nil {
			_ = errR.Close()
			_ = errW.Close()
			_ = specR.Close()
			_ = specW.Close()
			return -1, true, sErr
		}

		// Close child ends in parent immediately after Start.
		_ = errW.Close()
		_ = specR.Close()

		// Stream InitSpec to child FD 4 asynchronously so arbitrarily large specs cannot deadlock.
		writeDone := make(chan struct{})
		go func() {
			_, _ = specW.Write(specBytes)
			_ = specW.Close()
			close(writeDone)
		}()

		// Read CLOEXEC init-error pipe: EOF with 0 bytes proves syscall.Exec succeeded.
		initErrRaw, _ := io.ReadAll(io.LimitReader(errR, 8192))
		_ = errR.Close()
		<-writeDone

		waitErr := cmd.Wait()
		if ctx.Err() != nil {
			return -1, false, fmt.Errorf("caged command aborted: %w", ctx.Err())
		}
		if len(initErrRaw) > 0 {
			return -1, false, fmt.Errorf("cage-init containment failure: %s", strings.TrimSpace(string(initErrRaw)))
		}
		if waitErr == nil {
			return 0, false, nil
		}
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			return exitErr.ExitCode(), false, nil
		}
		return -1, false, waitErr
	}

	if cfg.Profile.EnableNamespaces {
		code, startFailed, err := trySpawn(true)
		if err == nil {
			return code, true, nil
		}
		if !startFailed {
			// Containment setup inside __cage-init failed; never silently retry without namespaces.
			return -1, true, err
		}
		if cfg.Profile.RequireNamespaces {
			return -1, false, fmt.Errorf("namespace isolation required but failed: %w", err)
		}
		// Graceful fallback when host AppArmor restricts unprivileged CLONE_NEWUSER:
		// Landlock LSM + seccomp-BPF IP/syscall filter + NO_NEW_PRIVS + RLIMITs still enforce full containment.
	}

	code, _, err := trySpawn(false)
	return code, false, err
}

// RunCaptured executes a caged command and returns stdout, stderr, and the attestation receipt.
func RunCaptured(cfg RunConfig) (string, string, *AttestationReceipt, error) {
	var outBuf, errBuf bytes.Buffer
	cfg.Stdout = &outBuf
	cfg.Stderr = &errBuf
	rec, err := Run(cfg)
	return outBuf.String(), errBuf.String(), rec, err
}
