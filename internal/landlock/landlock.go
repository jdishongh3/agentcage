//go:build linux

package landlock

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"runtime"
	"syscall"
	"unsafe"
)

// Linux Landlock LSM syscall numbers (identical on amd64 and arm64 since Linux 5.13).
const (
	sysLandlockCreateRuleset uintptr = 444
	sysLandlockAddRule       uintptr = 445
	sysLandlockRestrictSelf  uintptr = 446

	landlockCreateRulesetVersion uintptr = 1 << 0
	landlockRulePathBeneath      uintptr = 1

	oPath = 0x200000 // Linux O_PATH (010000000 octal on amd64/arm64)
)

// Landlock filesystem, network, and IPC scope access flags (ABI v1..v10+).
const (
	AccessFSExecute     uint64 = 1 << 0
	AccessFSWriteFile   uint64 = 1 << 1
	AccessFSReadFile    uint64 = 1 << 2
	AccessFSReadDir     uint64 = 1 << 3
	AccessFSRemoveDir   uint64 = 1 << 4
	AccessFSRemoveFile  uint64 = 1 << 5
	AccessFSMakeChar    uint64 = 1 << 6
	AccessFSMakeDir     uint64 = 1 << 7
	AccessFSMakeReg     uint64 = 1 << 8
	AccessFSMakeSock    uint64 = 1 << 9
	AccessFSMakeFifo    uint64 = 1 << 10
	AccessFSMakeBlock   uint64 = 1 << 11
	AccessFSMakeSym     uint64 = 1 << 12
	AccessFSRefer       uint64 = 1 << 13 // ABI v2
	AccessFSTruncate    uint64 = 1 << 14 // ABI v3
	AccessFSIoctlDev    uint64 = 1 << 15 // ABI v5
	AccessFSResolveUnix uint64 = 1 << 16 // ABI v9

	AccessNetBindTCP        uint64 = 1 << 0 // ABI v4
	AccessNetConnectTCP     uint64 = 1 << 1 // ABI v4
	AccessNetBindUDP        uint64 = 1 << 2 // ABI v10
	AccessNetConnectSendUDP uint64 = 1 << 3 // ABI v10

	ScopeAbstractUnixSocket uint64 = 1 << 0 // ABI v6
	ScopeSignal             uint64 = 1 << 1 // ABI v6
)

// ApplyOptions configures Landlock LSM enforcement beyond basic RO/RW paths.
type ApplyOptions struct {
	ROPaths         []string
	RWPaths         []string
	ExecOnlyPaths   []string // Paths granted read+exec when NoExecPaths is enabled
	BlockNet        bool
	NoExecOnROPaths bool // Strip AccessFSExecute from ROPaths (used for BlockExecAfterInit)
	NoExecOnRWPaths bool // Strip AccessFSExecute from RWPaths (W^X enforcement)
}

// ProbeABIVersion queries the running Linux kernel for its supported Landlock LSM ABI version.
// Returns 0 if Landlock is disabled or unsupported.
func ProbeABIVersion() int {
	v, _, errno := syscall.Syscall(sysLandlockCreateRuleset, 0, 0, landlockCreateRulesetVersion)
	if errno != 0 {
		return 0
	}
	return int(v)
}

// HandledFSMaskForABI returns the maximum filesystem access bitmask valid for `abi`.
func HandledFSMaskForABI(abi int) uint64 {
	var mask uint64 = AccessFSExecute | AccessFSWriteFile | AccessFSReadFile | AccessFSReadDir |
		AccessFSRemoveDir | AccessFSRemoveFile | AccessFSMakeChar | AccessFSMakeDir |
		AccessFSMakeReg | AccessFSMakeSock | AccessFSMakeFifo | AccessFSMakeBlock | AccessFSMakeSym
	if abi >= 2 {
		mask |= AccessFSRefer
	}
	if abi >= 3 {
		mask |= AccessFSTruncate
	}
	if abi >= 5 {
		mask |= AccessFSIoctlDev
	}
	if abi >= 9 {
		mask |= AccessFSResolveUnix
	}
	return mask
}

// HandledNetMaskForABI returns the handled TCP/UDP network restriction bitmask valid for `abi`.
func HandledNetMaskForABI(abi int, blockNet bool) uint64 {
	if !blockNet || abi < 4 {
		return 0
	}
	mask := AccessNetBindTCP | AccessNetConnectTCP
	if abi >= 10 {
		mask |= AccessNetBindUDP | AccessNetConnectSendUDP
	}
	return mask
}

// HandledScopeMaskForABI returns the IPC/signal scope isolation bitmask valid for `abi`.
// On ABI v6+, restricts connecting to external abstract UNIX sockets and signaling
// processes outside the Landlock domain.
func HandledScopeMaskForABI(abi int) uint64 {
	if abi >= 6 {
		return ScopeAbstractUnixSocket | ScopeSignal
	}
	return 0
}

// ReadOnlyMaskForABI returns read + execute permissions for directories/files.
func ReadOnlyMaskForABI(abi int, isDir bool) uint64 {
	if isDir {
		return AccessFSExecute | AccessFSReadFile | AccessFSReadDir
	}
	return AccessFSExecute | AccessFSReadFile
}

// ReadWriteMaskForABI returns read + write + execute permissions scoped to `abi`.
// Device node creation (MAKE_CHAR / MAKE_BLOCK) and external pathname UNIX socket
// resolution (RESOLVE_UNIX) are intentionally excluded even for writable directories.
func ReadWriteMaskForABI(abi int, isDir bool) uint64 {
	if isDir {
		m := HandledFSMaskForABI(abi)
		m &^= AccessFSMakeChar | AccessFSMakeBlock | AccessFSResolveUnix
		return m
	}
	m := AccessFSExecute | AccessFSReadFile | AccessFSWriteFile
	if abi >= 3 {
		m |= AccessFSTruncate
	}
	if abi >= 5 {
		m |= AccessFSIoctlDev
	}
	return m
}

// Apply enforces a Linux Landlock LSM ruleset allowing read-only access to `roPaths` and
// read-write access to `rwPaths`, while optionally denying all TCP/UDP bind/connect on ABI v4+/v10+
// and isolating abstract UNIX sockets & cross-domain signals on ABI v6+.
// Caller MUST have already set PR_SET_NO_NEW_PRIVS = 1.
func Apply(roPaths, rwPaths []string, blockTCPNet bool) (int, int, error) {
	return ApplyWithOptions(ApplyOptions{
		ROPaths:  roPaths,
		RWPaths:  rwPaths,
		BlockNet: blockTCPNet,
	})
}

// ApplyWithOptions enforces a Linux Landlock LSM ruleset using fine-grained options.
// Caller MUST have already set PR_SET_NO_NEW_PRIVS = 1.
func ApplyWithOptions(opts ApplyOptions) (int, int, error) {
	abi := ProbeABIVersion()
	if abi <= 0 {
		return 0, 0, fmt.Errorf("linux Landlock LSM not available on this kernel")
	}

	fsMask := HandledFSMaskForABI(abi)
	netMask := HandledNetMaskForABI(abi, opts.BlockNet)
	scopeMask := HandledScopeMaskForABI(abi)

	// struct landlock_ruleset_attr layout:
	//   [0:8]   handled_access_fs  (ABI v1+)
	//   [8:16]  handled_access_net (ABI v4+)
	//   [16:24] scoped             (ABI v6+)
	var attrBuf [24]byte
	binary.LittleEndian.PutUint64(attrBuf[0:8], fsMask)
	attrSize := uintptr(8)
	if abi >= 6 {
		binary.LittleEndian.PutUint64(attrBuf[8:16], netMask)
		binary.LittleEndian.PutUint64(attrBuf[16:24], scopeMask)
		attrSize = 24
	} else if abi >= 4 && netMask != 0 {
		binary.LittleEndian.PutUint64(attrBuf[8:16], netMask)
		attrSize = 16
	}

	rulesetFD, _, errno := syscall.Syscall(
		sysLandlockCreateRuleset,
		uintptr(unsafe.Pointer(&attrBuf[0])),
		attrSize,
		0,
	)
	runtime.KeepAlive(&attrBuf)
	if errno != 0 {
		return abi, 0, fmt.Errorf("landlock_create_ruleset(abi=%d) failed: %w", abi, errno)
	}
	defer syscall.Close(int(rulesetFD))

	rulesAdded := 0
	type ruleKey struct {
		path      string
		rw        bool
		stripExec bool
	}
	seenRules := make(map[ruleKey]struct{}, len(opts.ROPaths)+len(opts.RWPaths)+len(opts.ExecOnlyPaths))
	addPath := func(path string, rw bool, stripExec bool) error {
		if path == "" {
			return nil
		}
		key := ruleKey{path: path, rw: rw, stripExec: stripExec}
		if _, dup := seenRules[key]; dup {
			return nil
		}
		seenRules[key] = struct{}{}
		// Open with O_PATH first and fstat the open FD to eliminate stat-to-open TOCTOU.
		fd, err := syscall.Open(path, oPath|syscall.O_CLOEXEC, 0)
		if err != nil {
			// Skip optional system paths that don't exist on every distro (e.g. /lib64)
			if os.IsNotExist(err) || errors.Is(err, syscall.ENOTDIR) {
				return nil
			}
			return fmt.Errorf("open O_PATH %s: %w", path, err)
		}
		defer syscall.Close(fd)

		var st syscall.Stat_t
		if err := syscall.Fstat(fd, &st); err != nil {
			return fmt.Errorf("fstat O_PATH %s: %w", path, err)
		}
		isDir := (st.Mode & syscall.S_IFMT) == syscall.S_IFDIR

		var access uint64
		if rw {
			access = ReadWriteMaskForABI(abi, isDir)
		} else {
			access = ReadOnlyMaskForABI(abi, isDir)
		}
		if stripExec {
			access &^= AccessFSExecute
		}
		if access == 0 {
			return nil
		}

		// Exact 12-byte packed `struct landlock_path_beneath_attr`:
		//   uint64_t allowed_access (offset 0)
		//   int32_t  parent_fd      (offset 8)
		var ruleBuf [12]byte
		binary.LittleEndian.PutUint64(ruleBuf[0:8], access)
		binary.LittleEndian.PutUint32(ruleBuf[8:12], uint32(fd))

		_, _, rErr := syscall.Syscall6(
			sysLandlockAddRule,
			rulesetFD,
			landlockRulePathBeneath,
			uintptr(unsafe.Pointer(&ruleBuf[0])),
			0, 0, 0,
		)
		runtime.KeepAlive(&ruleBuf)
		if rErr != 0 {
			return fmt.Errorf("landlock_add_rule(%s) failed: %w", path, rErr)
		}
		rulesAdded++
		return nil
	}

	for _, p := range opts.ROPaths {
		if err := addPath(p, false, opts.NoExecOnROPaths); err != nil {
			return abi, rulesAdded, err
		}
	}
	for _, p := range opts.RWPaths {
		if err := addPath(p, true, opts.NoExecOnRWPaths); err != nil {
			return abi, rulesAdded, err
		}
	}
	for _, p := range opts.ExecOnlyPaths {
		if err := addPath(p, false, false); err != nil {
			return abi, rulesAdded, err
		}
	}

	_, _, restrictErr := syscall.Syscall(sysLandlockRestrictSelf, rulesetFD, 0, 0)
	if restrictErr != 0 {
		return abi, rulesAdded, fmt.Errorf("landlock_restrict_self failed: %w", restrictErr)
	}
	return abi, rulesAdded, nil
}
