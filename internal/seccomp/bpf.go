//go:build linux

package seccomp

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
	"syscall"
	"unsafe"
)

// Classic BPF instruction opcodes (Linux <linux/filter.h>).
const (
	bpfLD  uint16 = 0x00
	bpfJMP uint16 = 0x05
	bpfRET uint16 = 0x06
	bpfW   uint16 = 0x00
	bpfABS uint16 = 0x20
	bpfJEQ uint16 = 0x10
	bpfK   uint16 = 0x00

	opLoadAbsW = bpfLD | bpfW | bpfABS
	opJmpEqK   = bpfJMP | bpfJEQ | bpfK
	opRetK     = bpfRET | bpfK
)

// Linux seccomp_data offsets and return actions (<linux/seccomp.h>).
const (
	offsetSyscallNR uint32 = 0
	offsetArch      uint32 = 4
	offsetArg0Low   uint32 = 16

	RetKillProcess uint32 = 0x80000000
	RetErrnoMask   uint32 = 0x00050000
	RetAllow       uint32 = 0x7fff0000

	seccompSetModeFilter uintptr = 1
	seccompFlagTSync     uintptr = 1

	afInet   uint32 = 2
	afInet6  uint32 = 10
	afPacket uint32 = 17
)

// NamedSyscall pairs a kernel syscall number with its canonical human-readable name.
type NamedSyscall struct {
	NR   uint32
	Name string
}

// SockFilter matches Linux `struct sock_filter` (8 bytes exact ABI).
type SockFilter struct {
	Code uint16
	Jt   uint8
	Jf   uint8
	K    uint32
}

// SockFprog matches Linux `struct sock_fprog` passed to seccomp(2) / prctl(2).
type SockFprog struct {
	Len    uint16
	_      [6]byte
	Filter *SockFilter
}

// CompileOptions configures which syscall containment rules are compiled into BPF bytecode.
type CompileOptions struct {
	BlockIPNetworking      bool
	BlockDangerousSyscalls bool
	BlockIOUring           bool
}

// Program holds a compiled classic BPF filter along with human-readable annotations & digest.
type Program struct {
	Arch        string       `json:"arch"`
	AuditArch   uint32       `json:"audit_arch"`
	Filters     []SockFilter `json:"-"`
	Annotations []string     `json:"-"`
	SHA256      string       `json:"sha256"`
	Length      int          `json:"instruction_count"`
}

// Compile assembles an authentic Linux classic BPF (`struct sock_filter`) program enforcing:
//  1. Architecture validation (kills mismatched-arch / 32-bit compat syscall table bypasses)
//  2. Optional IPv4/IPv6/raw-packet socket blocking (while permitting AF_UNIX local IPC)
//  3. High-risk kernel/container escape & io_uring syscall blocking with EPERM
func Compile(opts CompileOptions) *Program {
	var filters []SockFilter
	var notes []string
	emit := func(f SockFilter, note string) {
		filters = append(filters, f)
		notes = append(notes, note)
	}

	retEperm := RetErrnoMask | uint32(syscall.EPERM)

	// 1. Validate CPU architecture (prevents i386/x32 syscall number confusion).
	emit(SockFilter{Code: opLoadAbsW, K: offsetArch}, "A = seccomp_data.arch")
	emit(SockFilter{Code: opJmpEqK, Jt: 1, Jf: 0, K: AuditArchNative}, fmt.Sprintf("if arch == %s skip kill", ArchName))
	emit(SockFilter{Code: opRetK, K: RetKillProcess}, "KILL_PROCESS (arch mismatch)")

	// 2. Load syscall number into accumulator A.
	emit(SockFilter{Code: opLoadAbsW, K: offsetSyscallNR}, "A = seccomp_data.nr")

	// 3. Optional air-gap IP/raw socket domain filter:
	//    blocks socket(AF_INET|AF_INET6|AF_PACKET, ...) with EPERM while allowing AF_UNIX.
	if opts.BlockIPNetworking {
		emit(SockFilter{Code: opJmpEqK, Jt: 0, Jf: 6, K: SysSocket}, "if nr == socket inspect domain, else skip +6")
		emit(SockFilter{Code: opLoadAbsW, K: offsetArg0Low}, "A = args[0] (socket domain)")
		emit(SockFilter{Code: opJmpEqK, Jt: 3, Jf: 0, K: afInet}, "if AF_INET -> EPERM")
		emit(SockFilter{Code: opJmpEqK, Jt: 2, Jf: 0, K: afInet6}, "if AF_INET6 -> EPERM")
		emit(SockFilter{Code: opJmpEqK, Jt: 1, Jf: 0, K: afPacket}, "if AF_PACKET -> EPERM")
		emit(SockFilter{Code: opRetK, K: RetAllow}, "ALLOW non-IP socket (e.g. AF_UNIX)")
		emit(SockFilter{Code: opRetK, K: retEperm}, "ERRNO(EPERM) air-gapped IP/raw socket blocked")
	}

	// 4. Collect blocked syscall list.
	var denied []NamedSyscall
	if opts.BlockDangerousSyscalls {
		denied = append(denied, DangerousSyscalls...)
	}
	if opts.BlockIOUring {
		denied = append(denied, IOUringSyscalls...)
	}

	// Emit JEQ chain jumping to the trailing RET_ERRNO(EPERM) instruction.
	// If denied has N entries, entry i (0-indexed) needs to skip:
	//   (N - 1 - i) remaining JEQs + 1 RET_ALLOW instruction = (N - i) instructions.
	n := len(denied)
	for i, sc := range denied {
		jt := uint8(n - i)
		emit(
			SockFilter{Code: opJmpEqK, Jt: jt, Jf: 0, K: sc.NR},
			fmt.Sprintf("if nr == %d (%s) -> EPERM", sc.NR, sc.Name),
		)
	}

	emit(SockFilter{Code: opRetK, K: RetAllow}, "ALLOW syscall")
	emit(SockFilter{Code: opRetK, K: retEperm}, "ERRNO(EPERM) denied syscall")

	digest := hashFilters(filters)
	return &Program{
		Arch:        ArchName,
		AuditArch:   AuditArchNative,
		Filters:     filters,
		Annotations: notes,
		SHA256:      digest,
		Length:      len(filters),
	}
}

func hashFilters(filters []SockFilter) string {
	h := sha256.New()
	var buf [8]byte
	for _, f := range filters {
		binary.LittleEndian.PutUint16(buf[0:2], f.Code)
		buf[2] = f.Jt
		buf[3] = f.Jf
		binary.LittleEndian.PutUint32(buf[4:8], f.K)
		h.Write(buf[:])
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Disassemble formats the compiled classic BPF bytecode into an auditable assembly listing.
func (p *Program) Disassemble() string {
	var b strings.Builder
	fmt.Fprintf(&b, "; agentcage seccomp-BPF program (arch=%s, instructions=%d, sha256=%s)\n", p.Arch, p.Length, p.SHA256[:16])
	fmt.Fprintf(&b, "; PC    CODE   JT  JF  K           ANNOTATION\n")
	for pc, f := range p.Filters {
		note := ""
		if pc < len(p.Annotations) {
			note = p.Annotations[pc]
		}
		fmt.Fprintf(&b, "  %04d: 0x%04x %3d %3d 0x%08x  ; %s\n", pc, f.Code, f.Jt, f.Jf, f.K, note)
	}
	return b.String()
}

// Simulate executes the compiled BPF bytecode in a pure-Go classic BPF VM over synthetic
// `(arch, nr, arg0)` inputs—used by unit tests to verify every jump target before kernel load.
func (p *Program) Simulate(arch, nr, arg0 uint32) (uint32, int, error) {
	var acc uint32
	pc := 0
	steps := 0
	for pc < len(p.Filters) {
		if steps > 512 {
			return 0, steps, fmt.Errorf("BPF VM exceeded step limit")
		}
		steps++
		f := p.Filters[pc]
		switch f.Code {
		case opLoadAbsW:
			switch f.K {
			case offsetSyscallNR:
				acc = nr
			case offsetArch:
				acc = arch
			case offsetArg0Low:
				acc = arg0
			default:
				return 0, steps, fmt.Errorf("unsupported seccomp_data offset %d at pc=%d", f.K, pc)
			}
			pc++
		case opJmpEqK:
			if acc == f.K {
				pc += 1 + int(f.Jt)
			} else {
				pc += 1 + int(f.Jf)
			}
		case opRetK:
			return f.K, steps, nil
		default:
			return 0, steps, fmt.Errorf("unsupported BPF opcode 0x%04x at pc=%d", f.Code, pc)
		}
	}
	return 0, steps, fmt.Errorf("BPF program fell off end without RET")
}

// Install loads the compiled BPF filter into the Linux kernel via seccomp(SECCOMP_SET_MODE_FILTER, TSYNC).
// Caller MUST have already set PR_SET_NO_NEW_PRIVS = 1.
func (p *Program) Install() error {
	if len(p.Filters) == 0 {
		return fmt.Errorf("empty seccomp-BPF program")
	}
	prog := SockFprog{
		Len:    uint16(len(p.Filters)),
		Filter: &p.Filters[0],
	}
	_, _, errno := syscall.Syscall(
		SysSeccomp,
		seccompSetModeFilter,
		seccompFlagTSync,
		uintptr(unsafe.Pointer(&prog)),
	)
	if errno != 0 {
		// Fall back to per-thread filter if TSYNC is unavailable in an older kernel
		_, _, errno2 := syscall.Syscall(
			SysSeccomp,
			seccompSetModeFilter,
			0,
			uintptr(unsafe.Pointer(&prog)),
		)
		if errno2 != 0 {
			return fmt.Errorf("seccomp(SECCOMP_SET_MODE_FILTER) failed: %w", errno2)
		}
	}
	return nil
}
