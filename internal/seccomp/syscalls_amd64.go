//go:build linux && amd64

package seccomp

const (
	AuditArchNative uint32  = 0xc000003e // AUDIT_ARCH_X86_64
	ArchName                = "x86_64"
	X32SyscallBit   uint32  = 0x40000000 // __X32_SYSCALL_BIT
	SysSeccomp      uintptr = 317
	SysSocket       uint32  = 41
	SysSocketpair   uint32  = 53
	SysClone        uint32  = 56
	SysClone3       uint32  = 435
)

// DangerousSyscalls lists linux/amd64 syscalls commonly abused for container/sandbox escape,
// process injection, kernel module loading, eBPF tampering, new mount API escapes,
// file-handle breakouts, and namespace escapes.
var DangerousSyscalls = []NamedSyscall{
	{NR: 101, Name: "ptrace"},
	{NR: 310, Name: "process_vm_readv"},
	{NR: 311, Name: "process_vm_writev"},
	{NR: 440, Name: "process_madvise"},
	{NR: 165, Name: "mount"},
	{NR: 166, Name: "umount2"},
	{NR: 155, Name: "pivot_root"},
	{NR: 428, Name: "open_tree"},
	{NR: 429, Name: "move_mount"},
	{NR: 430, Name: "fsopen"},
	{NR: 431, Name: "fsconfig"},
	{NR: 432, Name: "fsmount"},
	{NR: 433, Name: "fspick"},
	{NR: 442, Name: "mount_setattr"},
	{NR: 272, Name: "unshare"},
	{NR: 308, Name: "setns"},
	{NR: 321, Name: "bpf"},
	{NR: 246, Name: "kexec_load"},
	{NR: 320, Name: "kexec_file_load"},
	{NR: 175, Name: "init_module"},
	{NR: 313, Name: "finit_module"},
	{NR: 176, Name: "delete_module"},
	{NR: 298, Name: "perf_event_open"},
	{NR: 323, Name: "userfaultfd"},
	{NR: 250, Name: "keyctl"},
	{NR: 248, Name: "add_key"},
	{NR: 249, Name: "request_key"},
	{NR: 169, Name: "reboot"},
	{NR: 167, Name: "swapon"},
	{NR: 168, Name: "swapoff"},
	{NR: 161, Name: "chroot"},
	{NR: 164, Name: "settimeofday"},
	{NR: 227, Name: "clock_settime"},
	{NR: 303, Name: "name_to_handle_at"},
	{NR: 304, Name: "open_by_handle_at"},
	{NR: 438, Name: "pidfd_getfd"},
	{NR: 312, Name: "kcmp"},
	{NR: 103, Name: "syslog"},
	{NR: 170, Name: "sethostname"},
	{NR: 171, Name: "setdomainname"},
	{NR: 179, Name: "quotactl"},
	{NR: 443, Name: "quotactl_fd"},
	{NR: 447, Name: "memfd_secret"},
	{NR: 154, Name: "modify_ldt"},
	{NR: 172, Name: "iopl"},
	{NR: 173, Name: "ioperm"},
}

// IOUringSyscalls blocks io_uring asynchronous rings (frequent kernel attack surface).
var IOUringSyscalls = []NamedSyscall{
	{NR: 425, Name: "io_uring_setup"},
	{NR: 426, Name: "io_uring_enter"},
	{NR: 427, Name: "io_uring_register"},
}

// FilelessExecSyscalls blocks fileless memory-backed execution when BlockExecAfterInit is enabled.
var FilelessExecSyscalls = []NamedSyscall{
	{NR: 319, Name: "memfd_create"},
	{NR: 322, Name: "execveat"},
}
