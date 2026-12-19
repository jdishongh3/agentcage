//go:build linux

package sandbox

import (
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"syscall"

	"github.com/jdishongh3/agentcage/internal/landlock"
	"github.com/jdishongh3/agentcage/internal/profile"
	"github.com/jdishongh3/agentcage/internal/seccomp"
)

const (
	prSetNoNewPrivs uintptr = 38
	rlimitAS        int     = 9 // RLIMIT_AS on Linux
	rlimitCPU       int     = 0 // RLIMIT_CPU
	rlimitFSize     int     = 1 // RLIMIT_FSIZE
	rlimitNoFile    int     = 7 // RLIMIT_NOFILE
)

// ExecInit runs inside the re-exec'd `__cage-init` process right before `syscall.Exec`.
// Locks to a single OS thread, applies RLIMITs -> PR_SET_NO_NEW_PRIVS -> Landlock LSM ->
// seccomp-BPF bytecode filter, then replaces the process image with the target command.
func ExecInit() error {
	runtime.LockOSThread()

	rawSpec := os.Getenv(InitEnvKey)
	if rawSpec == "" {
		return fmt.Errorf("missing %s", InitEnvKey)
	}
	_ = os.Unsetenv(InitEnvKey)

	var spec InitSpec
	if err := json.Unmarshal([]byte(rawSpec), &spec); err != nil {
		return fmt.Errorf("decode init spec: %w", err)
	}

	if spec.WorkDir != "" {
		if err := os.Chdir(spec.WorkDir); err != nil {
			return fmt.Errorf("chdir %s: %w", spec.WorkDir, err)
		}
	}

	// 1. Apply per-process kernel RLIMIT ceilings
	if err := applyResourceLimits(spec.Profile.Limits); err != nil {
		return err
	}

	// 2. Permanently disable SUID / capability privilege escalation (required by Landlock + seccomp)
	if _, _, errno := syscall.Syscall6(syscall.SYS_PRCTL, prSetNoNewPrivs, 1, 0, 0, 0, 0); errno != 0 {
		return fmt.Errorf("prctl(PR_SET_NO_NEW_PRIVS) failed: %w", errno)
	}

	// 3. Enforce Linux Landlock LSM filesystem (+ ABI v4 TCP net) allowlist
	if spec.EnforceLandlock {
		ro := append([]string{}, spec.Profile.ReadOnlyPaths...)
		ro = append(ro, spec.ExtraROPaths...)
		rw := append([]string{}, spec.Profile.ReadWritePaths...)
		rw = append(rw, spec.ExtraRWPaths...)
		blockTCP := spec.Profile.NetworkMode == "airgap"
		if _, _, err := landlock.Apply(ro, rw, blockTCP); err != nil {
			return fmt.Errorf("landlock lockdown failed: %w", err)
		}
	}

	// 4. Compile & load classic seccomp-BPF filter into the Linux kernel
	if spec.EnforceSeccomp {
		prog := seccomp.Compile(seccomp.CompileOptions{
			BlockIPNetworking:      spec.Profile.NetworkMode == "airgap",
			BlockDangerousSyscalls: spec.Profile.BlockDangerousSyscalls,
			BlockIOUring:           spec.Profile.BlockIOUring,
		})
		if err := prog.Install(); err != nil {
			return fmt.Errorf("seccomp-BPF install failed: %w", err)
		}
	}

	// 5. Replace process image via execve with scrubbed environment
	return syscall.Exec(spec.TargetPath, spec.TargetArgs, spec.CleanEnv)
}

func setClampedRlimit(resource int, maxVal uint64) error {
	if maxVal == 0 {
		return nil
	}
	var cur syscall.Rlimit
	if err := syscall.Getrlimit(resource, &cur); err != nil {
		return err
	}
	target := maxVal
	if cur.Max != ^uint64(0) && target > cur.Max {
		target = cur.Max
	}
	next := syscall.Rlimit{Cur: target, Max: target}
	return syscall.Setrlimit(resource, &next)
}

func applyResourceLimits(lim profile.ResourceLimits) error {
	if lim.MaxMemoryMB > 0 {
		if err := setClampedRlimit(rlimitAS, lim.MaxMemoryMB*1024*1024); err != nil {
			return fmt.Errorf("set RLIMIT_AS: %w", err)
		}
	}
	if lim.MaxCPUSeconds > 0 {
		if err := setClampedRlimit(rlimitCPU, lim.MaxCPUSeconds); err != nil {
			return fmt.Errorf("set RLIMIT_CPU: %w", err)
		}
	}
	if lim.MaxOpenFiles > 0 {
		if err := setClampedRlimit(rlimitNoFile, lim.MaxOpenFiles); err != nil {
			return fmt.Errorf("set RLIMIT_NOFILE: %w", err)
		}
	}
	if lim.MaxFileSizeMB > 0 {
		if err := setClampedRlimit(rlimitFSize, lim.MaxFileSizeMB*1024*1024); err != nil {
			return fmt.Errorf("set RLIMIT_FSIZE: %w", err)
		}
	}
	return nil
}
