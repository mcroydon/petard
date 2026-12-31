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

## v0.3.0 — Rich HTTP Workers, Static Assets & Native `blood-web` Worker Runtime ✅ (Current)
- [x] **Structured HTTP status/headers/query/redirects (`PTWKR02` / `PTHTTP01`)** across both `wasm_guest` and `lua_guest` with CRLF & hop-by-hop header sanitization
- [x] **Native `anomalyco/blood-web` Cloudflare Worker support** (`bw_http_handle` & multi-step `bw_http_start`/`bw_http_resume`/`bw_http_flush`/`bw_http_close`, `REPLY`, `REPLY_B64`, `REDIRECT`, `ASSET`, `FETCH`) running zero-import `wasm32` workers inside hardware HVF/KVM microVMs
- [x] **Jailed static site & asset bundle serving (`kind = "static"` & `assets_dir`)** with traversal rejection, MIME typing (`application/wasm`, `text/html`), immutable `/assets/*` caching, and `404.html` fallback
- [x] **Verified end-to-end 4-layer Pure-Blood Edge Stack ([`mcroydon/bloodmist`](https://github.com/mcroydon/bloodmist)):** `bloodbal` → Unix domain socket → `petard --workers 4` → `blood-web` SSR/WASM site + Blood-Wasm/Lua/native microservices → `bloodkey`

## v0.3.3 — Direct Blood-to-Blood Storage Hostcalls & Embedded Runtime ✅ (Current)
- [x] **Direct Blood-to-Blood embedding (`DirectRuntime`):** zero-socket in-process dispatch for `bloodmist` (`dispatch_with_storage`) with direct KV, `b4` R2 (`HOST_FN_R2_GET/PUT/DEL`), and `bloodrow` SQL (`HOST_FN_SQL_QUERY`) hypercalls
- [x] **Wasm & Lua storage bindings:** `petard_r2_get/put/del` + `petard_sql_query` imports in `wasm_guest.c` and `r2_get/put/del` + `sql_query` builtins in `lua_guest.c` gated by `allow_r2` / `allow_sql` manifest policies

## v0.3.4 – v0.3.5 — Live App Hot-Swap, Triggers, Multi-Core Pools & Linux ARM64 KVM ✅ (Current)
- [x] **Live app upsert/remove & trigger manifest fields (`v0.3.4`):** `DirectRuntime.upsert_app` / `remove_app` / `reload_app_from_disk` for zero-downtime hot-reload & live deploy, plus `crons`, `queues`, and `rate_limit_rpm` fields in `workers.toml`
- [x] **Single-binary multi-core VM pools (`v0.3.5`):** Linux `/dev/kvm` in-process N-VM worker pool (`DirectRuntime.load_pool`) and macOS Apple Silicon HVF lock-free `mmap` shared-memory ring IPC (`pkg/hv/shm.blood` `ShmChannel`) across child worker processes
- [x] **Linux ARM64 `/dev/kvm` backend (`v0.3.5`):** Full `aarch64` `KVM_SET_ONE_REG`/`KVM_GET_ONE_REG` EL1h vCPU reset, hypercall/abort decoding, and snapshot save/restore for AWS Graviton / Ampere / ARM64 Linux hosts

## v0.3.7 — WASI Preview 1, Expanded Lua Stdlib & Dirty-Page Incremental Snapshots ✅ (Current)
- [x] **WASI Preview 1 (`guests/runtimes/wasm_guest.c`):** `wasi_snapshot_preview1` (`fd_write`, `fd_read`, `clock_time_get`, `clock_res_get`, `random_get`, `environ_sizes_get`, `environ_get`, `args_sizes_get`, `args_get`, `proc_exit`, `fd_fdstat_get`, `fd_prestat_get`, `fd_close`, `fd_seek`, `sched_yield`) mapping HTTP request body → stdin, stdout → HTTP response, stderr → logs, and HTTP metadata → CGI/WASI env vars under capability-gated policy
- [x] **Expanded Lua Stdlib (`guests/runtimes/lua_guest.c`):** Full Lua tables (`{ ... }`, `t.k`, `t[k]`, `#t`), `string.*`, `table.*`, `math.*`, native `json.encode` / `json.decode`, `type`, `random_hex`, and `break`
- [x] **Dirty-Page Incremental Snapshot Restore (`pkg/hv/c/petard_hv_macos.c` + `petard_hv_linux.c`):** Linux `KVM_MEM_LOG_DIRTY_PAGES` + `KVM_GET_DIRTY_LOG` and Apple Silicon HVF stage-2 write-protect dirty bitmaps with coalesced `hv_vm_protect` — cutting `hello.bin` warm restore+run P50 from **23.5 µs → 9.0 µs** (**103,000+ runs/sec**) with **97–98.75% of RAM untouched** (`hv.DirtyStats` + `DirectRuntime.dirty_stats`)

## v0.3.8 — Distributed Daemon `--r2-backend` & `--sql-backend` Parity ✅ (Current)
- [x] **Remote `b4` R2 & `bloodrow` SQL HTTP backends in `petard daemon` (`--r2-backend`, `--sql-backend` / manifest `r2_backend`, `sql_backend`):** Standalone multi-process `petard daemon` workers now route `r2_get`/`r2_put`/`r2_del` and `sql_query` microVM hostcalls over HTTP to distributed `b4` and `bloodrow` tiers (`Sandbox.run_with_remote_storage`), matching single-binary `DirectRuntime` parity

## v0.3.10 — Pre-Internet Security & Hypervisor Boundary Audit ✅ (Current)
- [x] **Threat model & hypervisor boundary audit ([`SECURITY.md`](./SECURITY.md)):** Full line-by-line review of the C hypervisor shims (`petard_hv_macos.c`, `petard_hv_linux.c`, `petard_shm.c`), Blood hostcall dispatcher (`pkg/petard/petard.blood`), WASI/Wasm interpreter (`wasm_guest.c`), and Lua runtime (`lua_guest.c`)
- [x] **SHM IPC & GPA boundary hardening:** Cached host-private `slot_cap` in `petard_shm_t` (eliminating `MAP_SHARED` TOCTOU OOB `memcpy`), `O_NOFOLLOW` + regular-file + NUL-byte rejection, `-EPROTO` on forged lengths, `gpa + size` 64-bit wraparound guard before overlap checks on HVF & KVM, and whitespace rejection in host HTTP fetch URLs
- [x] **Wasm/WASI & Lua interpreter hardening:** Strict bounds checks on Wasm module sections/types/locals/globals/blocks, `memory.grow` wraparound fix, `INT_MIN / -1` trap guards, WASI `iovs_len <= 1024` & `random_get` cap + error propagation, Lua `random_hex` stack-leak fix, recursion/nesting/string-size/step-gas bounds, and a live 11-probe adversarial red-team suite (`tools/conformance/redteam_probe.py`) in CI

## v0.3.13 — Semantic HTTP Error Statuses on Hostile / Trapped MicroVM Runs ✅ (Current)
- [x] **Semantic HTTP error statuses (`pkg/daemon/http_worker.blood`, `daemon.blood`, `direct.blood`):** Hostile or trapped microVM executions no longer return `HTTP 200 OK` (on `/v1/apps/<name>/run`) or flat `500` (on route dispatch). `http_status_for_exit` maps `UnauthorizedHostCall`/`InvalidHypercall`/`InvalidGuestPointer` → `403 Forbidden`, `Timeout` & Lua step-gas abort (`code=11`) → `408 Request Timeout`, `OutputLimitExceeded` → `413 Content Too Large`, `HypercallLimitExceeded` → `429 Too Many Requests`, `GuestAbort`/`MemoryFault`/`IllegalInsn` → `422 Unprocessable Entity`, and `UnknownExit` → `500 Internal Server Error` across all response modes.

## Explicit Non-Goals
- **Not a Docker / full-Linux container runtime:** `petard` intentionally avoids booting guest Linux kernels, OCI rootfs layers, `virtio-net`/TAP bridges, or POSIX syscall emulation to keep its trusted computing base tiny (7 hypercalls) and latency sub-millisecond. Any Docker-like full-OS container orchestration belongs in a separate layer built on top.
