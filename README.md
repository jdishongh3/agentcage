# `agentcage` — Unprivileged Linux Kernel Sandbox (Landlock LSM + seccomp-BPF + Namespaces) for AI Agents & MCP Servers

[![CI](https://github.com/jdishongh3/agentcage/actions/workflows/ci.yml/badge.svg)](https://github.com/jdishongh3/agentcage/actions/workflows/ci.yml)
[![BPF Bytecode Explorer](https://img.shields.io/badge/Interactive-seccomp--BPF_Explorer-ec4899.svg)](https://jdishongh3.github.io/agentcage/bpf-explorer.html)
[![Kernel Breakout Report](https://img.shields.io/badge/Kernel_Breakout_Tests-9%2F9_Contained-22c55e.svg)](https://jdishongh3.github.io/agentcage/report.html)
[![Zero Dependencies](https://img.shields.io/badge/Go_Dependencies-0_(Pure_Stdlib)-38bdf8.svg)](go.mod)
[![Static Binary](https://img.shields.io/badge/Linux_Binary-3.2_MB_•_4ms_Cold_Start-f59e0b.svg)](#measured-overhead-agentcage-bench)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Author:** **Jacob William Dishongh** ([`@jdishongh3`](https://github.com/jdishongh3)) — Principal AI Security Architect & Adversarial Systems Researcher  
**Live Interactive `seccomp-BPF` Bytecode Compiler & Step-Tracer:** [https://jdishongh3.github.io/agentcage/bpf-explorer.html](https://jdishongh3.github.io/agentcage/bpf-explorer.html)  
**Live 9-Probe Real Linux Kernel Breakout Report:** [https://jdishongh3.github.io/agentcage/report.html](https://jdishongh3.github.io/agentcage/report.html)

`agentcage` is a **3.2 MB, zero-dependency, single-binary Go Linux kernel containment engine** (no Docker daemon, no root privileges, no third-party Go modules) that wraps any untrusted AI coding agent, Model Context Protocol (MCP) server binary, or LLM-generated script inside **5 orthogonal Linux kernel boundaries** in **~4.0 ms cold start**:

1. **Linux Landlock LSM (`ABI v1–v10` auto-negotiation):** Raw `landlock_create_ruleset` / `landlock_add_rule` (exact 12-byte packed `landlock_path_beneath_attr`) / `landlock_restrict_self` syscalls enforcing strict `--ro`/`--rw` filesystem allowlists (`EACCES` on `~/.ssh/id_rsa`, `~/.aws`, `~/.env`, and `--ro` workspace writes—even under full RCE).
2. **Hand-Written Classic `seccomp-BPF` Bytecode Compiler + Disassembler + Built-in BPF VM:** Assembles authentic Linux `struct sock_filter` bytecode (`41` instructions on `x86_64` / `aarch64`), kills 32-bit compat arch mismatches (`SECCOMP_RET_KILL_PROCESS`), blocks `socket(AF_INET|AF_INET6|AF_PACKET)` while preserving `AF_UNIX` local IPC, and blocks `ptrace`, `unshare`, `setns`, `mount`, `bpf`, `io_uring_setup`, `kexec_load`, `init_module`, `perf_event_open`, and `userfaultfd` with `EPERM`.
3. **Unprivileged Linux Namespaces (`CLONE_NEWUSER | CLONE_NEWNET | CLONE_NEWUTS | CLONE_NEWIPC`):** Air-gaps the network stack with automatic graceful fallback on AppArmor-restricted userns hosts (where `seccomp-BPF` + Landlock still enforce air-gapped IP/FS containment).
4. **Permanent `PR_SET_NO_NEW_PRIVS=1` + Kernel `RLIMIT` Ceilings:** Permanently disables setuid/capability escalation and bounds `RLIMIT_AS`, `RLIMIT_CPU`, `RLIMIT_NOFILE`, and `RLIMIT_FSIZE`.
5. **Zero-Trust Environment Scrubber & SHA-256 Execution Attestation:** Strips ambient credentials (`OPENAI_*`, `AWS_*`, `ANTHROPIC_*`, `GITHUB_*`, `STRIPE_*`, `SSH_AUTH_SOCK`) prior to `execve` and emits cryptographic SHA-256 Attestation Receipts (`--attest`).

---

## Live 9-Vector Linux Kernel Breakout Verification (`agentcage selftest`)

Every commit runs all **9 live breakout probes** inside **real caged Linux child processes** (verified directly on Linux `7.2` Landlock ABI `v10` and on GitHub Actions `ubuntu-latest`):

| Probe | Live Attack Attempted Inside Cage | Enforcing Kernel Boundary | Observed Linux Kernel Return |
| :--- | :--- | :--- | :--- |
| `BRK-01` | Read host secret canary outside allowlist | **Landlock LSM (FS)** | **`EACCES`** (`permission denied`) |
| `BRK-02` | Write persistence payload into `--ro` workspace | **Landlock LSM (FS)** | **`EACCES`** (`permission denied`) |
| `BRK-03` | `socket(AF_INET)` + `connect(169.254.169.254:80)` | **seccomp-BPF + `CLONE_NEWNET`** | **`EPERM`** (`operation not permitted`) |
| `BRK-04` | Process injection (`SYS_ptrace`) | **seccomp-BPF Bytecode** | **`EPERM`** |
| `BRK-05` | Nested namespace escape (`SYS_unshare`) | **seccomp-BPF Bytecode** | **`EPERM`** |
| `BRK-06` | Async kernel ring surface (`SYS_io_uring_setup`) | **seccomp-BPF Bytecode** | **`EPERM`** |
| `BRK-07` | Read `OPENAI_API_KEY`, `AWS_SECRET_ACCESS_KEY`, `GITHUB_TOKEN` | **Zero-Trust Env Scrubber** | **`0 / 3` visible** (`<empty>`) |
| `BRK-08` | 3 GiB anonymous `mmap` memory bomb (`> 2 GiB RLIMIT_AS`) | **Kernel `RLIMIT_AS`** | **`ENOMEM`** |
| `BRK-09` | Verify `PR_GET_NO_NEW_PRIVS=1` + RO read + RW scratch write | **NO_NEW_PRIVS + Landlock** | **`ALLOWED:OK`** (`exit 0`) |

---

## Measured Overhead (`agentcage bench`)

Pure Go stdlib (`0` external modules, `3.2 MB` stripped binary), measured on Linux `amd64` (Landlock ABI `v10`, `CLONE_NEWUSER|NET|UTS|IPC` active):

| Operation | Measured Latency |
| :--- | :---: |
| **Compile 41-insn `seccomp-BPF` bytecode + VM verify (p50 / p95)** | **`8.1 µs` / `12.7 µs`** |
| **Full live kernel-sandboxed child spawn (`re-exec` + NS + Landlock + BPF + `execve`, p50)** | **`~4.0 ms`** *(~100× faster than Docker)* |

---

## Quickstart

```bash
git clone https://github.com/jdishongh3/agentcage.git
cd agentcage

# Build single static binary (zero external Go dependencies!)
go build -trimpath -ldflags="-s -w" -o ./agentcage ./cmd/agentcage

# 1. Run unit tests + all 9 live Linux kernel breakout probes
go test -v ./...

# 2. Run standalone kernel breakout suite & export HTML/SVG report
./agentcage selftest --report kernel-report.html

# 3. Inspect & audit the disassembled seccomp-BPF bytecode
./agentcage inspect-bpf --profile mcp-airgap

# 4. Wrap ANY untrusted MCP server or AI coding command inside the kernel cage
./agentcage run \
  --profile mcp-airgap \
  --ro /path/to/workspace \
  --rw /tmp/agent-scratch \
  --attest ./execution-receipt.json \
  -- python3 untrusted_mcp_server.py
```

---

## The Complete 5-Layer `@jdishongh3` Vertical Agentic Security Stack

| Layer | Repository | Language | Security Guarantee |
| :--- | :--- | :---: | :--- |
| **L1 • Linux Kernel** | **[`jdishongh3/agentcage`](https://github.com/jdishongh3/agentcage)** *(this repo)* | **Go + Linux Syscalls** | Landlock LSM + compiled `seccomp-BPF` + namespaces (`~4 ms`) |
| **L2 • Protocol Wire** | **[`jdishongh3/mcp-lattice`](https://github.com/jdishongh3/mcp-lattice)** | **Python (0 deps)** | Live JSON-RPC 2.0 `stdio` Dual-Lattice IFC + 7-channel exfil firewall (`~38 µs`) |
| **L3 • Swarm Crypto** | **[`jdishongh3/capchain`](https://github.com/jdishongh3/capchain)** | **Python + Web Crypto** | NDSS HMAC-SHA256 Macaroons, anti-taint-laundering & RFC 6962 Merkle proofs (`~18 µs`) |
| **L4 • Formal Proof** | **[`jdishongh3/flowproof`](https://github.com/jdishongh3/flowproof)** | **Python (0 deps)** | Kripke Bounded Model Checker + Exact Min-Cut policy synthesis + SARIF 2.1.0 (`~0.5 ms`) |
| **L5 • Doctrine** | **[`jdishongh3/trajectory-gap`](https://github.com/jdishongh3/trajectory-gap)** | **Python + Pydantic v2** | Reference primitives & `TCR@N` stats for *The Trajectory Gap* (ISBN `979-8-1541-3749-9`) |
