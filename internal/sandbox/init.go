//go:build linux

package sandbox

import (
	"debug/elf"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"runtime"
	"strings"
	"syscall"
	"unsafe"

	"github.com/jdishongh3/agentcage/internal/landlock"
	"github.com/jdishongh3/agentcage/internal/profile"
	"github.com/jdishongh3/agentcage/internal/seccomp"
)

const (
	prSetDumpable       uintptr = 4
	prCapBSetDrop       uintptr = 24
	prSetNoNewPrivs     uintptr = 38
	prCapAmbient        uintptr = 47
	prCapAmbientClrAll  uintptr = 4
	linuxCapVersion3    uint32  = 0x20080522
	maxLinuxCaps        uintptr = 64

	rlimitCPU    int = 0 // RLIMIT_CPU
	rlimitFSize  int = 1 // RLIMIT_FSIZE
	rlimitCore   int = 4 // RLIMIT_CORE
	rlimitNProc  int = 6 // RLIMIT_NPROC
	rlimitNoFile int = 7 // RLIMIT_NOFILE
	rlimitAS     int = 9 // RLIMIT_AS on Linux

	initErrFD  = 3 // ExtraFiles[0]: CLOEXEC pipe back to supervisor for init errors
	initSpecFD = 4 // ExtraFiles[1]: pipe carrying InitSpec JSON from supervisor
)

type capUserHeader struct {
	version uint32
	pid     int32
}

type capUserData struct {
	effective   uint32
	permitted   uint32
	inheritable uint32
}

// ExecInit runs inside the re-exec'd `__cage-init` process right before `syscall.Exec`.
// Locks to a single OS thread, applies RLIMITs -> capability drop -> PR_SET_NO_NEW_PRIVS ->
// Landlock LSM -> seccomp-BPF bytecode filter, then replaces the process image with the target command.
func ExecInit() error {
	runtime.LockOSThread()

	// Ensure supervisor pipes are never inherited by the untrusted target after execve.
	syscall.CloseOnExec(initErrFD)
	syscall.CloseOnExec(initSpecFD)

	err := execInitLocked()
	if err != nil {
		reportInitError(err)
	}
	return err
}

func reportInitError(err error) {
	msg := err.Error()
	if len(msg) > 4096 {
		msg = msg[:4096]
	}
	_, _ = syscall.Write(initErrFD, []byte(msg))
	_ = syscall.Close(initErrFD)
}

func readInitSpec() ([]byte, error) {
	// Primary transport: dedicated pipe FD 4 (never touches /proc/<pid>/environ or MAX_ARG_STRLEN).
	var st syscall.Stat_t
	if err := syscall.Fstat(initSpecFD, &st); err == nil {
		f := os.NewFile(uintptr(initSpecFD), "agentcage-init-spec")
		raw, readErr := io.ReadAll(io.LimitReader(f, 4*1024*1024))
		_ = f.Close()
		if readErr != nil {
			return nil, fmt.Errorf("read init spec pipe: %w", readErr)
		}
		if len(raw) > 0 {
			return raw, nil
		}
	}
	// Fallback for direct/legacy invocation via environment variable.
	rawSpec := os.Getenv(InitEnvKey)
	if rawSpec == "" {
		return nil, fmt.Errorf("missing init spec (pipe fd %d and %s empty)", initSpecFD, InitEnvKey)
	}
	_ = os.Unsetenv(InitEnvKey)
	return []byte(rawSpec), nil
}

func execInitLocked() error {
	rawSpec, err := readInitSpec()
	if err != nil {
		return err
	}

	var spec InitSpec
	if err := json.Unmarshal(rawSpec, &spec); err != nil {
		return fmt.Errorf("decode init spec: %w", err)
	}
	if err := spec.Profile.NormalizeAndValidate(); err != nil {
		return fmt.Errorf("validate init profile: %w", err)
	}

	if spec.WorkDir != "" {
		if err := os.Chdir(spec.WorkDir); err != nil {
			return fmt.Errorf("chdir %s: %w", spec.WorkDir, err)
		}
	}

	// Inspect ELF PT_INTERP before Landlock restricts paths (used only when BlockExecAfterInit is set).
	var execOnlyPaths []string
	if spec.EnforceLandlock && spec.Profile.BlockExecAfterInit {
		execOnlyPaths = resolveInitialExecPaths(spec.TargetPath)
	}

	// 1. Mark init process non-dumpable and drop all Linux capabilities so the untrusted
	//    agent never inherits CAP_SYS_ADMIN/CAP_NET_ADMIN inside CLONE_NEWUSER.
	_, _, _ = syscall.Syscall6(syscall.SYS_PRCTL, prSetDumpable, 0, 0, 0, 0, 0)
	if err := dropAllCapabilities(); err != nil {
		return fmt.Errorf("drop capabilities failed: %w", err)
	}

	// 2. Permanently disable SUID / capability privilege escalation (required by Landlock + seccomp).
	if _, _, errno := syscall.Syscall6(syscall.SYS_PRCTL, prSetNoNewPrivs, 1, 0, 0, 0, 0); errno != 0 {
		return fmt.Errorf("prctl(PR_SET_NO_NEW_PRIVS) failed: %w", errno)
	}

	// 3. Enforce Linux Landlock LSM filesystem (+ ABI v4/v10 net + ABI v6 IPC/signal scope + ABI v9 UNIX).
	if spec.EnforceLandlock {
		ro := append([]string{}, spec.Profile.ReadOnlyPaths...)
		ro = append(ro, spec.ExtraROPaths...)
		rw := append([]string{}, spec.Profile.ReadWritePaths...)
		rw = append(rw, spec.ExtraRWPaths...)
		blockNet := spec.Profile.NetworkMode == "airgap"
		llOpts := landlock.ApplyOptions{
			ROPaths:         ro,
			RWPaths:         rw,
			ExecOnlyPaths:   execOnlyPaths,
			BlockNet:        blockNet,
			NoExecOnROPaths: spec.Profile.BlockExecAfterInit,
			NoExecOnRWPaths: spec.Profile.BlockExecAfterInit,
		}
		if _, _, err := landlock.ApplyWithOptions(llOpts); err != nil {
			return fmt.Errorf("landlock lockdown failed: %w", err)
		}
	}

	// 4. Compile & load classic seccomp-BPF filter into the Linux kernel.
	if spec.EnforceSeccomp {
		prog := seccomp.Compile(seccomp.CompileOptions{
			BlockIPNetworking:      spec.Profile.NetworkMode == "airgap",
			BlockDangerousSyscalls: spec.Profile.BlockDangerousSyscalls,
			BlockIOUring:           spec.Profile.BlockIOUring,
			BlockExecAfterInit:     spec.Profile.BlockExecAfterInit,
		})
		if err := prog.Install(); err != nil {
			return fmt.Errorf("seccomp-BPF install failed: %w", err)
		}
	}

	// 5. Apply per-process kernel RLIMIT ceilings AFTER Landlock + seccomp setup so tight
	//    MaxOpenFiles / MaxMemoryMB profiles never starve __cage-init setup syscalls.
	if err := applyResourceLimits(spec.Profile.Limits, spec.NamespacesActive); err != nil {
		return err
	}

	// 6. Replace process image via execve with scrubbed environment.
	//    On success, kernel atomically closes initErrFD (O_CLOEXEC).
	return syscall.Exec(spec.TargetPath, spec.TargetArgs, spec.CleanEnv)
}

func resolveInitialExecPaths(targetPath string) []string {
	seen := map[string]bool{targetPath: true}
	paths := []string{targetPath}
	add := func(p string) {
		if p != "" && !seen[p] {
			seen[p] = true
			paths = append(paths, p)
		}
	}
	addELFInterp := func(binPath string) {
		f, err := elf.Open(binPath)
		if err != nil {
			return
		}
		defer f.Close()
		for _, prog := range f.Progs {
			if prog.Type == elf.PT_INTERP {
				raw, err := io.ReadAll(io.LimitReader(prog.Open(), 4096))
				if err == nil {
					add(strings.TrimRight(string(raw), "\x00"))
				}
				break
			}
		}
	}

	// Handle `#! /path/to/interpreter` scripts as well as ELF binaries.
	if f, err := os.Open(targetPath); err == nil {
		var hdr [256]byte
		n, _ := f.Read(hdr[:])
		_ = f.Close()
		if n >= 3 && hdr[0] == '#' && hdr[1] == '!' {
			line := string(hdr[2:n])
			if idx := strings.IndexByte(line, '\n'); idx >= 0 {
				line = line[:idx]
			}
			fields := strings.Fields(strings.TrimRight(line, "\r"))
			if len(fields) > 0 {
				add(fields[0])
				addELFInterp(fields[0])
			}
		}
	}

	addELFInterp(targetPath)
	return paths
}

func dropAllCapabilities() error {
	// Clear ambient capabilities (ignore EINVAL on pre-4.3 kernels).
	_, _, _ = syscall.Syscall6(syscall.SYS_PRCTL, prCapAmbient, prCapAmbientClrAll, 0, 0, 0, 0)

	// Drop all bounding-set capabilities while CAP_SETPCAP may still be held.
	for capNum := uintptr(0); capNum < maxLinuxCaps; capNum++ {
		_, _, errno := syscall.Syscall6(syscall.SYS_PRCTL, prCapBSetDrop, capNum, 0, 0, 0, 0)
		if errno == syscall.EINVAL || errno == syscall.EPERM {
			break
		}
	}

	// Clear Effective, Permitted, and Inheritable capability bitmasks via capset(v3).
	hdr := capUserHeader{version: linuxCapVersion3, pid: 0}
	var data [2]capUserData
	_, _, errno := syscall.Syscall(
		syscall.SYS_CAPSET,
		uintptr(unsafe.Pointer(&hdr)),
		uintptr(unsafe.Pointer(&data[0])),
		0,
	)
	runtime.KeepAlive(&hdr)
	runtime.KeepAlive(&data)
	if errno != 0 {
		return errno
	}
	return nil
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

func mbToBytesSafe(mb uint64) (uint64, error) {
	const bytesPerMB = 1024 * 1024
	if mb > math.MaxUint64/bytesPerMB {
		return 0, fmt.Errorf("limit %d MB overflows uint64 bytes", mb)
	}
	return mb * bytesPerMB, nil
}

func applyResourceLimits(lim profile.ResourceLimits, nsActive bool) error {
	// Permanently disable core dumps (RLIMIT_CORE = 0) across execve to prevent
	// memory disclosure and coredump collector disk/CPU DoS.
	zero := syscall.Rlimit{Cur: 0, Max: 0}
	if err := syscall.Setrlimit(rlimitCore, &zero); err != nil {
		return fmt.Errorf("set RLIMIT_CORE: %w", err)
	}
	if lim.MaxMemoryMB > 0 {
		bytes, err := mbToBytesSafe(lim.MaxMemoryMB)
		if err != nil {
			return fmt.Errorf("set RLIMIT_AS: %w", err)
		}
		if err := setClampedRlimit(rlimitAS, bytes); err != nil {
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
		bytes, err := mbToBytesSafe(lim.MaxFileSizeMB)
		if err != nil {
			return fmt.Errorf("set RLIMIT_FSIZE: %w", err)
		}
		if err := setClampedRlimit(rlimitFSize, bytes); err != nil {
			return fmt.Errorf("set RLIMIT_FSIZE: %w", err)
		}
	}
	// Enforce RLIMIT_NPROC inside an isolated user namespace where Linux ucounts tracks
	// per-namespace processes cleanly (without colliding with the host user's thread count).
	if nsActive && lim.MaxProcesses > 0 {
		if err := setClampedRlimit(rlimitNProc, lim.MaxProcesses); err != nil {
			return fmt.Errorf("set RLIMIT_NPROC: %w", err)
		}
	}
	return nil
}
