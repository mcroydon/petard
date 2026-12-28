# Petard Roadmap

**Petard** is the hardware-isolated compute layer for a lightweight, pure-Blood **Cloudflare Workers-style edge platform** — running untrusted **Blood (compiled to Wasm), WebAssembly, Lua, and freestanding native** workers with sub-millisecond warm snapshots, composed cleanly with **`bloodbal`** (HTTP ingress & routing) and **`bloodkey`** (KV, cache, streams & state).

## v0.1.0 — Core Nano-VMM, Daemon, Lua & Wasm ✅ (Current)
- [x] Cross-platform Hypervisor HAL (`pkg/hv`): Apple Silicon `Hypervisor.framework` (ARM64) & Linux `/dev/kvm` (x86_64 4 KB hardware paging + W^X/NX, ARM64 skeleton)
- [x] Pure-Blood W^X loader (`pkg/loader`): ELF64, Mach-O 64-bit, and flat binary formats with 64 KB null/heap/stack unmapped guard pages
- [x] Default-deny capability policy & resource budgets (`pkg/policy`): RAM, wall-clock timeout watchdog, hypercall cap, output/log caps
- [x] Sub-millisecond writable-RAM + vCPU in-memory snapshots (`pkg/snapshot`, **23.5 µs** P50 native / **66.4 µs** P50 Lua warm restore+run)
- [x] Embeddable `pkg/petard` Blood library with host-side KV store and domain-allowlisted HTTP egress with secret header injection
- [x] Pre-warmed snapshot HTTP daemon (`petard daemon`) and live ANSI terminal dashboard (`petard top` / `--tui`)
- [x] Freestanding guest SDK (`sdk/petard_guest.h`), embedded Lua runtime (`petard lua`), and embedded WebAssembly 1.0 MVP interpreter (`petard wasm`)
- [x] 28-probe automated conformance & hostile security suite (`security_probe.py`, `daemon_egress_probe.py`, `runtimes_probe.py`)
- [x] Dual-OS CI (`macos-15` Apple Silicon + `ubuntu-24.04` Linux x86_64 `/dev/kvm`)

## v0.2.0 — Multi-App Workers Daemon, Blood-to-Wasm, Worker Pools & `bloodkey` KV Bridge ✅ (Current)
- [x] **Multi-app registry & host-side route/Host mapping:** declarative `workers.toml` manifest (`petard daemon --config`), `GET /v1/apps`, `POST /v1/apps/<name>/run`, and direct HTTP route/Host dispatch with zero VM swaps across Lua apps and zero guest NIC
- [x] **Pre-warmed multi-process worker pool (`--workers N`)** and **Unix domain socket transport (`--unix /tmp/petard.sock`)** using Blood `std.sys.Unix` + `std.tasks.PoolTasks` MPMC work-stealing channel (48 mixed concurrent requests across 4 Apple Silicon HVF workers in **33 ms**)
- [x] **Live `bloodkey` RESP2 KV backend (`pkg/kvclient`, `--kv-backend bloodkey://...`):** automatic per-worker namespace prefixes (`petard:<app>:<key>`) isolating worker state end-to-end
- [x] **First-class Blood-to-Wasm workers (`wasm32-unknown-unknown`):** full Wasm 1.0 MVP + bulk-memory interpreter in `wasm_guest.c` with `PTWKR01` HTTP envelope (`petard_req_method`/`path`/`body`, `petard_kv_get`/`set`, `petard_http_get`, `petard_write_out`), verified live in a 3-tier **`bloodbal → petard (blood_worker.wasm) → bloodkey`** chain!
- [x] **Deterministic Intel VT-x + AMD-V x86_64 `#PF` IDT + GDT trap handler** for exact `CR2`, `RIP`, and `I/D` (`insn_abort` vs `data_abort`) across all Linux KVM hosts

## v0.3.0 — WASI Preview 1, Linux ARM64 KVM, Hot-Reload Dev Loop & Richer Lua
- [ ] **Linux ARM64 `/dev/kvm` backend** (AWS Graviton / Ampere) and dirty-page incremental snapshot restore
- [ ] **`petard dev` hot-reload loop** & dynamic HTTP worker deploy API (`POST /v1/apps`)
- [ ] **WASI Preview 1 + HTTP headers/status control** across both `wasm_guest` and `lua_guest`
- [ ] **Read-only static asset bundles (`HC_FS_READ`):** mount jailed read-only directories/bundles into workers without block devices or a guest OS
- [ ] **Expanded Lua stdlib** (`table`, `string`, `math`, JSON) and audited HTTPS egress proxy helper with host-side secret injection

## v0.4.0 — Unified Blood Edge Stack (`bloodbal` + `petard` + `bloodkey`)
- [ ] **Turnkey Blood Workers topology:** declarative single-file manifest connecting **`bloodbal`** (ingress, routing, rate limits) → **`petard`** (sub-ms hardware-isolated Blood/Wasm/Lua workers) → **`bloodkey`** (KV, cache, Pub/Sub & Stream event triggers)
- [ ] **Cron & Stream-triggered workers** alongside HTTP triggers, plus on-disk warm snapshot caching
- [ ] **Independent threat-model & hypervisor boundary audit**

## Explicit Non-Goals
- **Not a Docker / full-Linux container runtime:** `petard` intentionally avoids booting guest Linux kernels, OCI rootfs layers, `virtio-net`/TAP bridges, or POSIX syscall emulation to keep its trusted computing base tiny (7 hypercalls) and latency sub-millisecond. Any Docker-like full-OS container orchestration belongs in a separate layer built on top.
