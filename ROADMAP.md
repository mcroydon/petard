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

## v0.2.0 — Multi-App Workers Daemon, Worker Pools & `bloodkey` KV Bridge
- [ ] **Multi-app registry & host-side port/route mapping:** host multiple untrusted Blood/Wasm/Lua workers inside `petard daemon` (`--map 8080=app_a.wasm`, `Host:` / path-prefix routing, per-app capability policies & secrets — zero guest NIC, host owns all sockets)
- [ ] **Pre-warmed multi-process worker pool (`--workers N`)** and Unix domain socket transport (`--unix /run/petard.sock`) for high-concurrency macOS HVF & seamless `bloodbal` upstream integration
- [ ] **Live `bloodkey` KV backend (`--kv-backend bloodkey://...`):** wire `HOST_FN_KV_GET` / `HOST_FN_KV_SET` to `bloodkey` over RESP2/3 with automatic per-worker namespace prefixes, ACL v2 isolation, and millisecond TTLs
- [ ] **Linux ARM64 `/dev/kvm` backend** (AWS Graviton / Ampere) and dirty-page incremental snapshot restore

## v0.3.0 — Blood-to-Wasm Workers, WASI-HTTP & Richer Lua
- [ ] **First-class Blood-to-Wasm worker workflow:** compile Blood handler functions (`blood build --target wasm32-unknown-unknown`) directly into `petard` hardware-isolated workers with a fast `petard dev` hot-reload loop
- [ ] **Workers HTTP / WASI Preview 1 ABI:** structured HTTP request/response ABI (method, path, headers, query, status, body) across both `wasm_guest` and `lua_guest`
- [ ] **Read-only static asset bundles (`HC_FS_READ`):** mount jailed read-only directories/bundles into workers without block devices or a guest OS
- [ ] **Expanded Lua stdlib** (`table`, `string`, `math`, JSON) and audited HTTPS egress proxy helper with host-side secret injection

## v0.4.0 — Unified Blood Edge Stack (`bloodbal` + `petard` + `bloodkey`)
- [ ] **Turnkey Blood Workers topology:** declarative single-file manifest connecting **`bloodbal`** (ingress, routing, rate limits) → **`petard`** (sub-ms hardware-isolated Blood/Wasm/Lua workers) → **`bloodkey`** (KV, cache, Pub/Sub & Stream event triggers)
- [ ] **Cron & Stream-triggered workers** alongside HTTP triggers, plus on-disk warm snapshot caching
- [ ] **Independent threat-model & hypervisor boundary audit**

## Explicit Non-Goals
- **Not a Docker / full-Linux container runtime:** `petard` intentionally avoids booting guest Linux kernels, OCI rootfs layers, `virtio-net`/TAP bridges, or POSIX syscall emulation to keep its trusted computing base tiny (7 hypercalls) and latency sub-millisecond. Any Docker-like full-OS container orchestration belongs in a separate layer built on top.
