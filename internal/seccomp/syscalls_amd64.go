//go:build linux && amd64

package seccomp

const (
	AuditArchNative uint32 = 0xc000003e // AUDIT_ARCH_X86_64
	ArchName               = "x86_64"
	SysSeccomp      uintptr = 317
	SysSocket       uint32 = 41
)

// DangerousSyscalls lists linux/amd64 syscalls commonly abused for container/sandbox escape,
// process injection, kernel module loading, eBPF tampering, and namespace escapes.
var DangerousSyscalls = []NamedSyscall{
	{NR: 101, Name: "ptrace"},
	{NR: 310, Name: "process_vm_readv"},
	{NR: 311, Name: "process_vm_writev"},
	{NR: 165, Name: "mount"},
	{NR: 166, Name: "umount2"},
	{NR: 155, Name: "pivot_root"},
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
}

// IOUringSyscalls blocks io_uring asynchronous rings (frequent kernel attack surface).
var IOUringSyscalls = []NamedSyscall{
	{NR: 425, Name: "io_uring_setup"},
	{NR: 426, Name: "io_uring_enter"},
	{NR: 427, Name: "io_uring_register"},
}
