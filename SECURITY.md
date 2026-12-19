# Security Policy & Linux Kernel Threat Model

## Defense-in-Depth Kernel Containment Architecture

`agentcage` provides **unprivileged Linux kernel containment** for untrusted AI coding agents, Model Context Protocol (MCP) server binaries, and LLM-generated scripts using five orthogonal kernel/OS boundaries (zero external dependencies, zero root privileges required):

1. **Linux Landlock LSM (`landlock_create_ruleset` / `landlock_add_rule` / `landlock_restrict_self`, ABI v1–v5+):** Enforces kernel-level filesystem allowlists (returning `EACCES` on any read/write outside explicit `--ro`/`--rw` paths—blocking `~/.ssh/id_rsa`, `~/.aws/credentials`, `~/.env`, and host persistence even under full RCE). On ABI v4+ (Linux 6.7+), also enforces kernel TCP bind/connect restrictions.
2. **Compiled `seccomp-BPF` Kernel Syscall Filter (`SECCOMP_SET_MODE_FILTER` + `TSYNC`):** Hand-assembled classic BPF (`struct sock_filter`) bytecode verifies CPU architecture (`AUDIT_ARCH_X86_64` / `AUDIT_ARCH_AARCH64`), blocks high-risk escape syscalls (`ptrace`, `process_vm_readv/writev`, `mount`, `umount2`, `pivot_root`, `unshare`, `setns`, `bpf`, `io_uring_setup`, `kexec_load`, `init_module`, `finit_module`, `perf_event_open`, `userfaultfd`, `keyctl`), and in air-gapped profiles blocks `socket(AF_INET/AF_INET6)` and `connect`/`sendto` directly at the syscall boundary (`EPERM`).
3. **Unprivileged Linux Namespaces (`CLONE_NEWUSER | CLONE_NEWNET | CLONE_NEWUTS | CLONE_NEWIPC`):** Isolates network interfaces (air-gapped loopback-only netns) whenever permitted by host userns policy, while `seccomp-BPF` + Landlock still enforce network and filesystem isolation on AppArmor-restricted hosts.
4. **Permanent Privilege Drop (`PR_SET_NO_NEW_PRIVS = 1`) & Kernel `RLIMIT` Ceilings:** Permanently disables setuid/file-capability privilege escalation and bounds virtual address space (`RLIMIT_AS`), CPU time (`RLIMIT_CPU`), open file descriptors (`RLIMIT_NOFILE`), and process count (`RLIMIT_NPROC`).
5. **Zero-Trust Environment Secret Scrubber:** Strips ambient credentials (`*_KEY`, `*_SECRET`, `*_TOKEN`, `*_PASSWORD`, `AWS_*`, `OPENAI_*`, `ANTHROPIC_*`, `GITHUB_*`, `STRIPE_*`, `SSH_AUTH_SOCK`) prior to `execve`.

## Reporting a Vulnerability

Please report sandbox escapes or BPF/Landlock defects privately via GitHub Security Advisories at `https://github.com/jdishongh3/agentcage/security/advisories/new`.
