//go:build linux && arm64

package seccomp

const (
	AuditArchNative uint32  = 0xc00000b7 // AUDIT_ARCH_AARCH64
	ArchName                = "aarch64"
	X32SyscallBit   uint32  = 0
	SysSeccomp      uintptr = 277
	SysSocket       uint32  = 198
	SysSocketpair   uint32  = 199
	SysClone        uint32  = 220
	SysClone3       uint32  = 435
)

var DangerousSyscalls = []NamedSyscall{
	{NR: 117, Name: "ptrace"},
	{NR: 270, Name: "process_vm_readv"},
	{NR: 271, Name: "process_vm_writev"},
	{NR: 440, Name: "process_madvise"},
	{NR: 40, Name: "mount"},
	{NR: 39, Name: "umount2"},
	{NR: 41, Name: "pivot_root"},
	{NR: 428, Name: "open_tree"},
	{NR: 429, Name: "move_mount"},
	{NR: 430, Name: "fsopen"},
	{NR: 431, Name: "fsconfig"},
	{NR: 432, Name: "fsmount"},
	{NR: 433, Name: "fspick"},
	{NR: 442, Name: "mount_setattr"},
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
	{NR: 264, Name: "name_to_handle_at"},
	{NR: 265, Name: "open_by_handle_at"},
	{NR: 438, Name: "pidfd_getfd"},
	{NR: 272, Name: "kcmp"},
	{NR: 116, Name: "syslog"},
	{NR: 161, Name: "sethostname"},
	{NR: 162, Name: "setdomainname"},
	{NR: 60, Name: "quotactl"},
	{NR: 443, Name: "quotactl_fd"},
	{NR: 447, Name: "memfd_secret"},
}

var IOUringSyscalls = []NamedSyscall{
	{NR: 425, Name: "io_uring_setup"},
	{NR: 426, Name: "io_uring_enter"},
	{NR: 427, Name: "io_uring_register"},
}

var FilelessExecSyscalls = []NamedSyscall{
	{NR: 279, Name: "memfd_create"},
	{NR: 281, Name: "execveat"},
}
