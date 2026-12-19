//go:build linux

package landlock

import (
	"encoding/binary"
	"fmt"
	"os"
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

// Landlock filesystem access flags (ABI v1..v5).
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

	AccessNetBindTCP    uint64 = 1 << 0 // ABI v4
	AccessNetConnectTCP uint64 = 1 << 1 // ABI v4
)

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
	return mask
}

// ReadOnlyMaskForABI returns read + execute permissions for directories/files.
func ReadOnlyMaskForABI(abi int, isDir bool) uint64 {
	if isDir {
		return AccessFSExecute | AccessFSReadFile | AccessFSReadDir
	}
	return AccessFSExecute | AccessFSReadFile
}

// ReadWriteMaskForABI returns read + write + execute permissions scoped to `abi`.
func ReadWriteMaskForABI(abi int, isDir bool) uint64 {
	if isDir {
		return HandledFSMaskForABI(abi)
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
// read-write access to `rwPaths`, while optionally denying all TCP bind/connect on ABI v4+.
// Caller MUST have already set PR_SET_NO_NEW_PRIVS = 1.
func Apply(roPaths, rwPaths []string, blockTCPNet bool) (int, int, error) {
	abi := ProbeABIVersion()
	if abi <= 0 {
		return 0, 0, fmt.Errorf("linux Landlock LSM not available on this kernel")
	}

	fsMask := HandledFSMaskForABI(abi)
	var attrBuf [16]byte
	binary.LittleEndian.PutUint64(attrBuf[0:8], fsMask)
	attrSize := uintptr(8)
	if abi >= 4 && blockTCPNet {
		binary.LittleEndian.PutUint64(attrBuf[8:16], AccessNetBindTCP|AccessNetConnectTCP)
		attrSize = 16
	}

	rulesetFD, _, errno := syscall.Syscall(
		sysLandlockCreateRuleset,
		uintptr(unsafe.Pointer(&attrBuf[0])),
		attrSize,
		0,
	)
	if errno != 0 {
		return abi, 0, fmt.Errorf("landlock_create_ruleset(abi=%d) failed: %w", abi, errno)
	}
	defer syscall.Close(int(rulesetFD))

	rulesAdded := 0
	addPath := func(path string, rw bool) error {
		info, err := os.Stat(path)
		if err != nil {
			// Skip optional system paths that don't exist on every distro (e.g. /lib64)
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		fd, err := syscall.Open(path, oPath|syscall.O_CLOEXEC, 0)
		if err != nil {
			return fmt.Errorf("open O_PATH %s: %w", path, err)
		}
		defer syscall.Close(fd)

		var access uint64
		if rw {
			access = ReadWriteMaskForABI(abi, info.IsDir())
		} else {
			access = ReadOnlyMaskForABI(abi, info.IsDir())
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
		if rErr != 0 {
			return fmt.Errorf("landlock_add_rule(%s) failed: %w", path, rErr)
		}
		rulesAdded++
		return nil
	}

	for _, p := range roPaths {
		if err := addPath(p, false); err != nil {
			return abi, rulesAdded, err
		}
	}
	for _, p := range rwPaths {
		if err := addPath(p, true); err != nil {
			return abi, rulesAdded, err
		}
	}

	_, _, restrictErr := syscall.Syscall(sysLandlockRestrictSelf, rulesetFD, 0, 0)
	if restrictErr != 0 {
		return abi, rulesAdded, fmt.Errorf("landlock_restrict_self failed: %w", restrictErr)
	}
	return abi, rulesAdded, nil
}
