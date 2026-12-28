# Petard Roadmap

## v0.1.0 — Core Nano-VMM, Daemon, Lua & Wasm (Current)
- [x] Cross-platform Hypervisor HAL (`pkg/hv`): Apple Silicon `Hypervisor.framework` (ARM64) & Linux `/dev/kvm` (x86_64 4 KB hardware paging + W^X/NX, ARM64 skeleton)
- [x] Pure-Blood W^X loader (`pkg/loader`): ELF64, Mach-O 64-bit, and flat binary formats with 64 KB null/heap/stack unmapped guard pages
- [x] Default-deny capability policy & resource budgets (`pkg/policy`): RAM, wall-clock timeout watchdog, hypercall cap, output/log caps
- [x] Sub-millisecond writable-RAM + vCPU in-memory snapshots (`pkg/snapshot`, ~23–31 µs warm restore+run)
- [x] Embeddable `pkg/petard` Blood library with host-side KV store and domain-allowlisted HTTP egress with secret header injection
- [x] Pre-warmed snapshot HTTP daemon (`petard daemon`) and live ANSI terminal dashboard (`petard top` / `--tui`)
- [x] Freestanding guest SDK (`sdk/petard_guest.h`), embedded Lua runtime (`petard lua`), and embedded WebAssembly 1.0 MVP interpreter (`petard wasm`)
- [x] 28-probe automated conformance & hostile security suite (`security_probe.py`, `daemon_egress_probe.py`, `runtimes_probe.py`)
- [x] Dual-OS CI (`macos-15` Apple Silicon + `ubuntu-24.04` Linux x86_64 with `/dev/kvm` verification)

## v0.2.0 — Multi-Worker Pools, Unix Sockets & Linux ARM64 KVM
- [ ] Pre-warmed multi-process worker pool (`petard daemon --workers N`) for high-concurrency macOS HVF execution (bypassing macOS's 1-VM-per-process limit while adding double OS-process + hardware-hypervisor isolation)
- [ ] Unix domain socket transport (`--unix /run/petard.sock`) alongside HTTP/1.1 with optional API key auth
- [ ] Complete Linux ARM64 `/dev/kvm` vCPU register & `HVC #0x051B` exit handling (for AWS Graviton / Ampere servers)
- [ ] Dirty-page tracking / incremental copy-on-write snapshot restore for large (> 16 MB) guest heaps
- [ ] Multi-image snapshot registry inside `petard daemon` (`POST /v1/images`, `POST /v1/run/:image`)

## v0.3.0 — Full WASI, Richer Scripting & Persistent Snapshots
- [ ] Full WebAssembly 1.0 + WASI Preview 1 syscall bridge (`fd_write`, `clock_time_get`, `random_get`, `args_get`, `environ_get`) inside `wasm_guest`
- [ ] Expanded Lua standard library (`table`, `string`, `math`, JSON encode/decode) and optional QuickJS freestanding guest image (`--js`)
- [ ] On-disk snapshot serialization (`petard snapshot save/load`) with integrity checksums
- [ ] Audited TLS egress helper / local mTLS egress proxy integration for HTTPS with secret injection

## v0.4.0 — Unikernels, Embeddable SDKs & Ecosystem Integrations
- [ ] Optional minimal Linux / Unikraft direct-boot mode (`petard boot --kernel ...`) for workloads that need a full POSIX layer
- [ ] First-class Blood embedding examples: untrusted Lua/Wasm request filters in `bloodbal` and sandboxed `EVAL` scripts in `bloodkey`
- [ ] Python, TypeScript, and MCP client SDKs for AI agent tool execution over `petard daemon`
- [ ] Independent threat-model & hypervisor boundary audit
