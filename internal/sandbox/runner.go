//go:build linux

package sandbox

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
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
}

// RunConfig configures a single caged execution.
type RunConfig struct {
	Profile          profile.Profile
	Command          []string
	WorkDir          string
	ExtraROPaths     []string
	ExtraRWPaths     []string
	ExtraEnvAllow    []string
	ExtraEnvInject   []string // Optional extra host env vars (used by selftest to verify scrubbing)
	Stdin            io.Reader
	Stdout           io.Writer
	Stderr           io.Writer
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

// Run executes `cfg.Command` inside an unprivileged Linux kernel sandbox via re-exec isolation.
func Run(cfg RunConfig) (*AttestationReceipt, error) {
	if len(cfg.Command) == 0 {
		return nil, fmt.Errorf("no command specified")
	}

	targetPath, err := exec.LookPath(cfg.Command[0])
	if err != nil {
		return nil, fmt.Errorf("resolve executable %q: %w", cfg.Command[0], err)
	}
	absTarget, err := filepath.Abs(targetPath)
	if err == nil {
		targetPath = absTarget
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
	})

	hostEnv := append([]string{}, os.Environ()...)
	hostEnv = append(hostEnv, cfg.ExtraEnvInject...)
	cleanEnv, scrubbed := profile.ScrubEnv(hostEnv, cfg.Profile, cfg.ExtraEnvAllow)

	// Always allow read-only access to the target executable itself so execve succeeds under Landlock
	extraRO := append([]string{targetPath}, cfg.ExtraROPaths...)

	spec := InitSpec{
		TargetPath:      targetPath,
		TargetArgs:      cfg.Command,
		WorkDir:         cfg.WorkDir,
		CleanEnv:        cleanEnv,
		Profile:         cfg.Profile,
		ExtraROPaths:    extraRO,
		ExtraRWPaths:    cfg.ExtraRWPaths,
		EnforceLandlock: landlock.ProbeABIVersion() > 0,
		EnforceSeccomp:  true,
	}
	specBytes, err := json.Marshal(spec)
	if err != nil {
		return nil, err
	}

	start := time.Now()
	exitCode, nsActive, runErr := spawnReexec(selfExe, string(specBytes), cfg)
	elapsedMS := float64(time.Since(start).Microseconds()) / 1000.0
	if runErr != nil {
		return nil, runErr
	}

	cmdHash := sha256.Sum256([]byte(strings.Join(cfg.Command, "\x00")))
	rec := &AttestationReceipt{
		ProfileName:      cfg.Profile.Name,
		Command:          cfg.Command,
		CommandSHA256:    hex.EncodeToString(cmdHash[:]),
		LandlockABI:      landlock.ProbeABIVersion(),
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
	recBytes, _ := json.Marshal(rec)
	recHash := sha256.Sum256(recBytes)
	rec.ReceiptSHA256 = hex.EncodeToString(recHash[:])
	return rec, nil
}

func spawnReexec(selfExe, specJSON string, cfg RunConfig) (int, bool, error) {
	trySpawn := func(useNS bool) (int, error) {
		cmd := exec.Command(selfExe, "__cage-init")
		cmd.Env = []string{InitEnvKey + "=" + specJSON}
		cmd.Stdin = cfg.Stdin
		cmd.Stdout = cfg.Stdout
		cmd.Stderr = cfg.Stderr

		if useNS {
			cloneFlags := uintptr(syscall.CLONE_NEWUSER | syscall.CLONE_NEWUTS | syscall.CLONE_NEWIPC)
			if cfg.Profile.NetworkMode == "airgap" {
				cloneFlags |= syscall.CLONE_NEWNET
			}
			cmd.SysProcAttr = &syscall.SysProcAttr{
				Cloneflags: cloneFlags,
				UidMappings: []syscall.SysProcIDMap{
					{ContainerID: 0, HostID: os.Getuid(), Size: 1},
				},
				GidMappings: []syscall.SysProcIDMap{
					{ContainerID: 0, HostID: os.Getgid(), Size: 1},
				},
			}
		}

		err := cmd.Run()
		if err == nil {
			return 0, nil
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode(), nil
		}
		return -1, err
	}

	if cfg.Profile.EnableNamespaces {
		code, err := trySpawn(true)
		if err == nil {
			return code, true, nil
		}
		if cfg.Profile.RequireNamespaces {
			return -1, false, fmt.Errorf("namespace isolation required but failed: %w", err)
		}
		// Graceful fallback when host AppArmor restricts unprivileged CLONE_NEWUSER:
		// Landlock LSM + seccomp-BPF IP/syscall filter + NO_NEW_PRIVS + RLIMITs still enforce full containment.
	}

	code, err := trySpawn(false)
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
