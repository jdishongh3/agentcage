//go:build linux && arm64

package seccomp

const (
	AuditArchNative uint32 = 0xc00000b7 // AUDIT_ARCH_AARCH64
	ArchName               = "aarch64"
	SysSeccomp      uintptr = 277
	SysSocket       uint32 = 198
)

var DangerousSyscalls = []NamedSyscall{
	{NR: 117, Name: "ptrace"},
	{NR: 270, Name: "process_vm_readv"},
	{NR: 271, Name: "process_vm_writev"},
	{NR: 40, Name: "mount"},
	{NR: 39, Name: "umount2"},
	{NR: 41, Name: "pivot_root"},
	{NR: 97, Name: "unshare"},
	{NR: 268, Name: "setns"},
	{NR: 280, Name: "bpf"},
	{NR: 104, Name: "kexec_load"},
	{NR: 294, Name: "kexec_file_load"},
	{NR: 105, Name: "init_module"},
	{NR: 273, Name: "finit_module"},
	{NR: 106, Name: "delete_module"},
	{NR: 241, Name: "perf_event_open"},
	{NR: 282, Name: "userfaultfd"},
	{NR: 219, Name: "keyctl"},
	{NR: 217, Name: "add_key"},
	{NR: 218, Name: "request_key"},
	{NR: 142, Name: "reboot"},
	{NR: 224, Name: "swapon"},
	{NR: 225, Name: "swapoff"},
	{NR: 51, Name: "chroot"},
	{NR: 170, Name: "settimeofday"},
	{NR: 112, Name: "clock_settime"},
}

var IOUringSyscalls = []NamedSyscall{
	{NR: 425, Name: "io_uring_setup"},
	{NR: 426, Name: "io_uring_enter"},
	{NR: 427, Name: "io_uring_register"},
}
