//go:build linux

package seccomp

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"unsafe"
)

// Classic BPF instruction opcodes (Linux <linux/filter.h>).
const (
	bpfLD   uint16 = 0x00
	bpfJMP  uint16 = 0x05
	bpfRET  uint16 = 0x06
	bpfW    uint16 = 0x00
	bpfABS  uint16 = 0x20
	bpfJEQ  uint16 = 0x10
	bpfJGE  uint16 = 0x30
	bpfJSET uint16 = 0x40
	bpfK    uint16 = 0x00

	opLoadAbsW = bpfLD | bpfW | bpfABS
	opJmpEqK   = bpfJMP | bpfJEQ | bpfK
	opJmpGeK   = bpfJMP | bpfJGE | bpfK
	opJmpSetK  = bpfJMP | bpfJSET | bpfK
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

	maxBPFInstructions = 4096 // Linux BPF_MAXINSNS
	maxJmpChunkSize    = 250  // Safely below uint8 max (255) for forward jt offsets

	afUnix uint32 = 1

	// Union of all Linux CLONE_NEW* namespace creation flags (<linux/sched.h>):
	// CLONE_NEWTIME (0x80) | CLONE_NEWNS (0x20000) | CLONE_NEWCGROUP (0x2000000) |
	// CLONE_NEWUTS (0x4000000) | CLONE_NEWIPC (0x8000000) | CLONE_NEWUSER (0x10000000) |
	// CLONE_NEWPID (0x20000000) | CLONE_NEWNET (0x40000000)
	CloneNewNSMask uint32 = 0x7e020080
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
	BlockExecAfterInit     bool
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

const (
	bstLeafSize = 6
)

func bstSize(count int) int {
	if count <= bstLeafSize {
		return count + 1 // count JEQs + 1 RET_ALLOW
	}
	mid := count / 2
	return 1 + bstSize(mid) + bstSize(count-mid)
}

func sortAndDedupSyscalls(s []NamedSyscall) []NamedSyscall {
	// Zero-allocation insertion sort (optimal for small syscall slices N <= ~64).
	for i := 1; i < len(s); i++ {
		cur := s[i]
		j := i - 1
		for j >= 0 && s[j].NR > cur.NR {
			s[j+1] = s[j]
			j--
		}
		s[j+1] = cur
	}
	if len(s) <= 1 {
		return s
	}
	w := 1
	for r := 1; r < len(s); r++ {
		if s[r].NR != s[w-1].NR {
			s[w] = s[r]
			w++
		}
	}
	return s[:w]
}

// Compile assembles an authentic Linux classic BPF (`struct sock_filter`) program enforcing:
//  1. Architecture validation + x32 ABI kill (kills mismatched-arch / 32-bit / x32 syscall table bypasses)
//  2. Optional strict AF_UNIX-only socket & socketpair allowlist (blocks AF_INET, AF_INET6, AF_PACKET,
//     AF_NETLINK, AF_VSOCK, AF_BLUETOOTH, AF_ALG, AF_XDP, etc. with EPERM)
//  3. Nested namespace escape blocking on clone(CLONE_NEW*) -> EPERM and clone3 -> ENOSYS
//  4. High-risk kernel/container escape, new mount API, io_uring, and optional fileless-exec blocking
//     using O(1) range fast-paths and a balanced binary search tree (O(log N) per syscall)
func Compile(opts CompileOptions) *Program {
	estCap := 40 + len(DangerousSyscalls) + len(IOUringSyscalls) + len(FilelessExecSyscalls)
	filters := make([]SockFilter, 0, estCap)
	notes := make([]string, 0, estCap)
	emit := func(f SockFilter, note string) {
		filters = append(filters, f)
		notes = append(notes, note)
	}

	retEperm := RetErrnoMask | uint32(syscall.EPERM)
	retEnosys := RetErrnoMask | uint32(syscall.ENOSYS)

	// 1. Validate CPU architecture (prevents i386/compat syscall number confusion).
	emit(SockFilter{Code: opLoadAbsW, K: offsetArch}, "A = seccomp_data.arch")
	emit(SockFilter{Code: opJmpEqK, Jt: 1, Jf: 0, K: AuditArchNative}, "if arch == "+ArchName+" skip kill")
	emit(SockFilter{Code: opRetK, K: RetKillProcess}, "KILL_PROCESS (arch mismatch)")

	// 2. Load syscall number into accumulator A and kill x32 ABI syscalls on x86_64.
	emit(SockFilter{Code: opLoadAbsW, K: offsetSyscallNR}, "A = seccomp_data.nr")
	if X32SyscallBit != 0 {
		emit(SockFilter{Code: opJmpGeK, Jt: 0, Jf: 1, K: X32SyscallBit}, "if nr >= 0x40000000 (x32 ABI) -> KILL_PROCESS")
		emit(SockFilter{Code: opRetK, K: RetKillProcess}, "KILL_PROCESS (x32 ABI bypass)")
	}

	// 3. Optional air-gap socket/socketpair domain allowlist:
	//    strictly allows ONLY AF_UNIX (1) and denies AF_INET, AF_INET6, AF_PACKET,
	//    AF_NETLINK, AF_VSOCK, and all other kernel socket families with EPERM.
	if opts.BlockIPNetworking {
		emit(SockFilter{Code: opJmpEqK, Jt: 0, Jf: 4, K: SysSocket}, "if nr == socket inspect domain, else skip +4")
		emit(SockFilter{Code: opLoadAbsW, K: offsetArg0Low}, "A = args[0] (socket domain)")
		emit(SockFilter{Code: opJmpEqK, Jt: 0, Jf: 1, K: afUnix}, "if domain == AF_UNIX -> ALLOW, else block AF_INET/AF_INET6/AF_PACKET/AF_NETLINK/AF_VSOCK")
		emit(SockFilter{Code: opRetK, K: RetAllow}, "ALLOW AF_UNIX local IPC socket")
		emit(SockFilter{Code: opRetK, K: retEperm}, "ERRNO(EPERM) air-gapped non-AF_UNIX socket blocked")

		emit(SockFilter{Code: opJmpEqK, Jt: 0, Jf: 4, K: SysSocketpair}, "if nr == socketpair inspect domain, else skip +4")
		emit(SockFilter{Code: opLoadAbsW, K: offsetArg0Low}, "A = args[0] (socketpair domain)")
		emit(SockFilter{Code: opJmpEqK, Jt: 0, Jf: 1, K: afUnix}, "if domain == AF_UNIX -> ALLOW, else block non-UNIX socketpair")
		emit(SockFilter{Code: opRetK, K: RetAllow}, "ALLOW AF_UNIX socketpair")
		emit(SockFilter{Code: opRetK, K: retEperm}, "ERRNO(EPERM) air-gapped non-AF_UNIX socketpair blocked")
	}

	// 4. Close nested namespace creation via clone(CLONE_NEW*) and clone3.
	if opts.BlockDangerousSyscalls {
		emit(SockFilter{Code: opJmpEqK, Jt: 0, Jf: 4, K: SysClone}, "if nr == clone inspect flags, else skip +4")
		emit(SockFilter{Code: opLoadAbsW, K: offsetArg0Low}, "A = args[0] (clone flags)")
		emit(SockFilter{Code: opJmpSetK, Jt: 1, Jf: 0, K: CloneNewNSMask}, "if flags & CLONE_NEW* != 0 -> EPERM")
		emit(SockFilter{Code: opRetK, K: RetAllow}, "ALLOW non-namespace clone (threads/fork)")
		emit(SockFilter{Code: opRetK, K: retEperm}, "ERRNO(EPERM) nested namespace clone blocked")

		emit(SockFilter{Code: opJmpEqK, Jt: 0, Jf: 1, K: SysClone3}, "if nr == clone3 -> ENOSYS (force fallback to filtered clone)")
		emit(SockFilter{Code: opRetK, K: retEnosys}, "ERRNO(ENOSYS) clone3 disabled to enforce clone(CLONE_NEW*) filter")
	}

	// 5. Collect, sort, and deduplicate blocked syscalls without heap map allocations.
	deniedCap := 0
	if opts.BlockDangerousSyscalls {
		deniedCap += len(DangerousSyscalls)
	}
	if opts.BlockIOUring {
		deniedCap += len(IOUringSyscalls)
	}
	if opts.BlockExecAfterInit {
		deniedCap += len(FilelessExecSyscalls)
	}
	denied := make([]NamedSyscall, 0, deniedCap)
	if opts.BlockDangerousSyscalls {
		denied = append(denied, DangerousSyscalls...)
	}
	if opts.BlockIOUring {
		denied = append(denied, IOUringSyscalls...)
	}
	if opts.BlockExecAfterInit {
		denied = append(denied, FilelessExecSyscalls...)
	}
	denied = sortAndDedupSyscalls(denied)

	if len(denied) == 0 {
		emit(SockFilter{Code: opRetK, K: RetAllow}, "ALLOW syscall")
	} else {
		// O(1) bounds fast-path: immediately ALLOW hot syscalls below min(denied) (e.g. read/write/mmap/brk)
		// or above max(denied) without traversing the search tree.
		minNR := denied[0].NR
		maxNR := denied[len(denied)-1].NR
		if minNR > 0 {
			emit(SockFilter{Code: opJmpGeK, Jt: 1, Jf: 0, K: minNR}, "if nr < "+strconv.FormatUint(uint64(minNR), 10)+" -> ALLOW (fast-path)")
			emit(SockFilter{Code: opRetK, K: RetAllow}, "ALLOW low syscall (fast-path)")
		}
		if maxNR < ^uint32(0) {
			emit(SockFilter{Code: opJmpGeK, Jt: 0, Jf: 1, K: maxNR + 1}, "if nr > "+strconv.FormatUint(uint64(maxNR), 10)+" -> ALLOW (fast-path)")
			emit(SockFilter{Code: opRetK, K: RetAllow}, "ALLOW high syscall (fast-path)")
		}

		treeSize := bstSize(len(denied))
		if treeSize <= maxJmpChunkSize {
			// Balanced binary search tree over sorted denied syscalls: O(log N) per syscall.
			epermPC := len(filters) + treeSize
			var emitBST func(sub []NamedSyscall)
			emitBST = func(sub []NamedSyscall) {
				if len(sub) <= bstLeafSize {
					for _, sc := range sub {
						jt := epermPC - (len(filters) + 1)
						emit(
							SockFilter{Code: opJmpEqK, Jt: uint8(jt), Jf: 0, K: sc.NR},
							"if nr == "+strconv.FormatUint(uint64(sc.NR), 10)+" ("+sc.Name+") -> EPERM",
						)
					}
					emit(SockFilter{Code: opRetK, K: RetAllow}, "ALLOW syscall")
					return
				}
				mid := len(sub) / 2
				pivot := sub[mid].NR
				leftSize := bstSize(mid)
				emit(
					SockFilter{Code: opJmpGeK, Jt: uint8(leftSize), Jf: 0, K: pivot},
					"if nr >= "+strconv.FormatUint(uint64(pivot), 10)+" -> skip +"+strconv.Itoa(leftSize),
				)
				emitBST(sub[:mid])
				emitBST(sub[mid:])
			}
			emitBST(denied)
			emit(SockFilter{Code: opRetK, K: retEperm}, "ERRNO(EPERM) denied syscall")
		} else {
			// Chunked linear fallback for very large deny sets (>250 tree instructions) so jt never overflows uint8.
			for start := 0; start < len(denied); start += maxJmpChunkSize {
				end := start + maxJmpChunkSize
				if end > len(denied) {
					end = len(denied)
				}
				chunk := denied[start:end]
				isLast := end == len(denied)
				n := len(chunk)
				for i, sc := range chunk {
					var jt uint8
					if isLast {
						jt = uint8(n - i)
					} else {
						jt = uint8(n - 1 - i)
					}
					jf := uint8(0)
					if !isLast && i == n-1 {
						jf = 1
					}
					emit(
						SockFilter{Code: opJmpEqK, Jt: jt, Jf: jf, K: sc.NR},
						"if nr == "+strconv.FormatUint(uint64(sc.NR), 10)+" ("+sc.Name+") -> EPERM",
					)
				}
				if !isLast {
					emit(SockFilter{Code: opRetK, K: retEperm}, "ERRNO(EPERM) denied syscall (chunk trampoline)")
				}
			}
			emit(SockFilter{Code: opRetK, K: RetAllow}, "ALLOW syscall")
			emit(SockFilter{Code: opRetK, K: retEperm}, "ERRNO(EPERM) denied syscall")
		}
	}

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

func shortDigest(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// Disassemble formats the compiled classic BPF bytecode into an auditable assembly listing.
func (p *Program) Disassemble() string {
	var b strings.Builder
	fmt.Fprintf(&b, "; agentcage seccomp-BPF program (arch=%s, instructions=%d, sha256=%s)\n", p.Arch, p.Length, shortDigest(p.SHA256, 16))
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
	maxSteps := len(p.Filters) + 1
	if maxSteps < 512 {
		maxSteps = 512
	}
	for pc < len(p.Filters) {
		if steps > maxSteps {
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
		case opJmpGeK:
			if acc >= f.K {
				pc += 1 + int(f.Jt)
			} else {
				pc += 1 + int(f.Jf)
			}
		case opJmpSetK:
			if (acc & f.K) != 0 {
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
	if len(p.Filters) > maxBPFInstructions {
		return fmt.Errorf("seccomp-BPF program has %d instructions (max %d)", len(p.Filters), maxBPFInstructions)
	}
	prog := SockFprog{
		Len:    uint16(len(p.Filters)),
		Filter: &p.Filters[0],
	}
	// Note: seccomp(SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC) returns a positive
	// TID (with errno == 0) if a sibling thread fails synchronization. Check BOTH r1 and errno
	// to avoid a silent fail-open on TSYNC failure.
	r1, _, errno := syscall.Syscall(
		SysSeccomp,
		seccompSetModeFilter,
		seccompFlagTSync,
		uintptr(unsafe.Pointer(&prog)),
	)
	runtime.KeepAlive(p.Filters)
	runtime.KeepAlive(&prog)
	if errno != 0 || r1 != 0 {
		// Fall back to per-thread filter on the OS-thread-locked init thread that calls execve.
		r2, _, errno2 := syscall.Syscall(
			SysSeccomp,
			seccompSetModeFilter,
			0,
			uintptr(unsafe.Pointer(&prog)),
		)
		runtime.KeepAlive(p.Filters)
		runtime.KeepAlive(&prog)
		if errno2 != 0 {
			return fmt.Errorf("seccomp(SECCOMP_SET_MODE_FILTER) failed: %w", errno2)
		}
		if r2 != 0 {
			return fmt.Errorf("seccomp(SECCOMP_SET_MODE_FILTER) unexpected return %d", r2)
		}
	}
	return nil
}
