# Changelog

All notable changes to `petard` are documented in this file.

## [0.3.14] - 2027-01-01

### Changed
- **Blood toolchain `0.0.28` → `0.0.30`:** Rebuilt and re-verified on Blood `0.0.30` (toolchain pin, lockfile, and CI setup action). No source or behavior changes.

## [0.3.6] - 2026-12-29

### Fixed
- **External-FFI C11 Compatibility (`pkg/hv/c/petard_shm.c`):** Replaced GNU inline asm `yield`/`pause` in `cpu_relax()` with pure C11 `atomic_thread_fence(memory_order_seq_cst)` so external Blood consumers compiling `petard` with `-fno-gnu-inline-asm` build cleanly.

## [0.3.5] - 2026-12-29

### Added
- **Complete Linux ARM64 `/dev/kvm` Backend (`pkg/hv/c/petard_hv_linux.c`):** Implemented full `#if defined(__aarch64__)` vCPU register reset (`KVM_SET_ONE_REG` for `X0..X30`, `PC`, `SP_EL1`, `PSTATE=EL1h`, `CPACR_EL1` FP/NEON, `SCTLR_EL1`), `petard_hv_set_ret`, `petard_hv_run` (`KVM_EXIT_HYPERCALL`, `0xF000` MMIO hypercall doorbell, `KVM_EXIT_SYSTEM_EVENT`/`HLT`, `ESR_EL1`/`FAR_EL1` abort decoding), and full vCPU snapshot save/restore (`petard_hv_save_vcpu`/`restore_vcpu`).
- **Lock-Free `mmap` Shared-Memory Ring IPC (`pkg/hv/c/petard_shm.c`, `pkg/hv/shm.blood`):** Added cache-line-aligned C11 acquire/release atomic `ShmChannel` (`create`, `open`, `submit`, `try_collect`, `call`, `poll_request`, `send_reply`, `close`, `close_and_unlink`) plus compact binary `DirectRequest`/`DirectResponse` SHM codecs in `pkg/daemon/direct.blood` for zero-copy multi-process Apple Silicon HVF scaling.
- **In-Process Multi-VM Pool (`DirectRuntime.load_pool`, `hv.supports_inproc_pool`):** Pre-warms `N` independent hardware microVMs inside one process on Linux `/dev/kvm` (`KVM_CREATE_VM` × N) with round-robin warm-slot dispatch, while automatically clamping to 1 in-process VM on macOS Hypervisor.framework (where multi-core hosts pair with `hv.ShmChannel` worker processes).

## [0.3.4] - 2026-12-29

### Added
- **Zero-Downtime App Hot-Swap API (`DirectRuntime.upsert_app`, `remove_app`, `reload_app_from_disk`):** Enables live worker deployment (`POST /v1/apps`, `DELETE /v1/apps/<name>`) and hot-reload dev servers (`bloodmist dev`) directly inside embedded `DirectRuntime` hosts without restarting the process.
- **Trigger & Rate-Limit Manifest Fields (`pkg/daemon/manifest.blood`):** Added `cron`/`crons`, `queue`/`queues`, and `rate_limit_rpm` fields to `[[app]]` blocks (`AppSpec` & `LoadedApp`, backwards-compatible defaults) plus `src_path` tracking on `LoadedApp`.

## [0.3.3] - 2026-12-29

### Added
- **Direct Wasm & Lua Storage Hostcalls (`HOST_FN_R2_GET/PUT/DEL`, `HOST_FN_SQL_QUERY`):** Added `DirectRuntime.dispatch_with_storage` and `Sandbox.run_with_storage` plus `allow_r2` / `allow_sql` manifest capabilities.

## [0.3.2] - 2026-12-28

Built and verified on **Blood `0.0.26`**.

### Changed
- **Blood `0.0.26` toolchain upgrade**: Updated `workspace.blood`, `README.md`, `SECURITY.md`, package versions, and SHA-pinned `setup-blood` workflows (`ci.yml`, `release.yml`) to Blood `0.0.26` (`5e39bf1df33b6f948a10ad29dc8060682bf0233d`).

## [0.3.1] - 2026-12-28

### Added
- **Direct Blood-to-Blood Embedding API (`pkg/daemon/direct.blood`, `pkg/petard/petard.blood`):**
  - Added `DirectRuntime` (`load`, `dispatch`, `close`) and `Sandbox.run_with_kv` so single-binary hosts like [`bloodmist`](https://github.com/mcroydon/bloodmist) can dispatch parsed HTTP requests and in-process KV operations directly into hardware microVMs with zero Unix/TCP socket hops.
  - Added `json_escape(s)` builtin to `guests/runtimes/lua_guest.c`.
  - Declared explicit `allow_ffi` and capability edges across all workspace packages for external Git dependency consumers.

### Performance
- **Wasm MicroVM Hot-Path Optimization (`guests/runtimes/wasm_guest.c`, `sdk/petard_guest.h`, `pkg/daemon/`):**
  - Eliminated redundant multi-megabyte scalar zero-clearing of pristine snapshot-restored heap RAM in `wasm_guest.c`, added a 512-entry direct-mapped jump-target cache (`find_matching_end_cached`) eliminating `O(N^2)` bytecode re-scans in loops, upgraded freestanding `memcpy`/`memset` in `sdk/petard_guest.h` to 64-bit word-aligned fast paths, and tightened Wasm snapshot heap budgets (cutting snapshot RAM copy in half for `blood-web` workers).

### Security
- **Wasm 64-bit Effective Address Bounds Checking & Call-Depth Guard (`guests/runtimes/wasm_guest.c`):**
  - Computed all Wasm linear-memory load/store effective addresses (`base + offset`) in `uint64_t` to prevent 32-bit wraparound bypasses of `mem_check`, enforced a 64-frame call-depth guard, and capped `blood-web` `WorkerAction` output size at `1 MB`.
- **`PTWKR02` Envelope Framing Sanitization (`pkg/daemon/http_worker.blood`):**
  - Stripped `\r`, `\n`, and `\0` from `method`, `host`, `path`, and `query` prior to constructing `PTWKR02` envelopes so untrusted inputs cannot spoof line-framed guest metadata.

## [0.3.0] - 2026-12-28

### Added
- **Structured HTTP Workers (`PTWKR02` / `PTHTTP01`) across Blood-to-Wasm & Lua (`pkg/daemon/http_worker.blood`, `guests/runtimes/`):**
  - Workers can now control HTTP status codes (`200`, `201`, `302`, `404`, etc.), `Content-Type` (`application/json`, `text/html`, `application/wasm`, etc.), custom response headers (with hop-by-hop filtering & CRLF injection protection), and inspect `req_host`, `req_query`, and case-insensitive `req_header(name)`.
  - 100% backward-compatible with v0.1/v0.2 plain-stdout workers (`PTWKR01` & raw payloads).
- **Native `anomalyco/blood-web` Zero-Import Cloudflare Worker Support (`guests/runtimes/wasm_guest.c`):**
  - Auto-detects compiled `blood-web` edge workers exporting `blood_alloc` + `bw_http_handle` or multi-step `bw_http_start` / `bw_http_resume` / `bw_http_flush` / `bw_http_close` and executes `WorkerReq` / `WorkerAction` (`REPLY`, `REPLY_B64`, `REDIRECT`, `ASSET`, `FETCH`) directly inside hardware-isolated HVF/KVM microVMs — zero JS shim, zero Node, zero Wrangler.
  - Dynamic Wasm linear memory sizing (`6 MB` heap / `8 MB` max RAM for larger `blood-web` modules while keeping tiny workers at `2.5 MB` for sub-ms snapshots) and bumped Wasm interpreter table/function limits (`1024` functions/table entries, `4096`-deep stack).
- **Jailed Static Asset Serving (`kind = "static"` & `assets_dir`):**
  - Serve static sites and `blood-web` `web_build.Site` bundles directly from `workers.toml` with traversal/symlink rejection, full MIME types (`application/wasm`, `text/html`, etc.), immutable `Cache-Control` for `/assets/*`, `HEAD` support, and custom `404.html` fallback.
  - Bumped `--workers N` Unix pool response buffer to `16 MB` for large `.wasm` islands and static assets.
- **Pure-Blood Cloudflare Workers Umbrella Stack (`mcroydon/bloodmist`):**
  - Verified live 4-layer stack (`bloodbal` → Unix socket → `petard --workers 4` → `blood-web` site & edge router + Blood-Wasm/Lua/native services → `bloodkey`).

### Fixed
- Fixed `examples/workers/bloodbal.toml` to use `[[pools]]` / `[[routes]]` (`path_prefix`) matching `bloodbal`'s TOML schema.

## [0.2.0] - 2026-12-28

### Added
- **Multi-App Workers Daemon & Declarative Manifest (`pkg/daemon`):**
  - Host multiple untrusted Blood-to-Wasm, WebAssembly, Lua, and native freestanding workers behind one HTTP port or Unix socket via `--config examples/workers/workers.toml` (`Host:` and path-prefix routing, `GET /v1/apps`, `POST /v1/apps/<name>/run`).
  - Zero hardware VM swaps when switching between Lua workers sharing the pre-warmed `lua_guest.bin` snapshot.
- **Multi-Process Hardware MicroVM Worker Pool (`--workers N`) & Unix Sockets (`--unix`):**
  - Spawns `N` independent OS-isolated `petard daemon` hardware VM processes bound to private Unix domain sockets and dispatches concurrent traffic across all `N` cores using `std.tasks.PoolTasks` + MPMC `std.sync.Channel` (48 mixed concurrent requests across 4 Apple Silicon HVF workers in **33.0 ms**).
  - Native Unix domain socket transport (`--unix`) via `std.sys.Unix` on both `petard daemon` and `petard top --unix`.
- **Live `bloodkey` RESP2 KV Backend (`pkg/kvclient`):**
  - Pure-Blood zero-FFI RESP2 client (`--kv-backend bloodkey://127.0.0.1:6379`) with automatic per-worker key namespace isolation (`petard:<app>:<key>`).
- **First-Class Blood-to-Wasm Workers (`examples/workers/blood_worker/`, `guests/runtimes/wasm_guest.c`):**
  - Upgraded `wasm_guest.c` to full Wasm 1.0 MVP + bulk-memory opcodes (`Global`, `Memory`, `Table`, `Elem`, `call_indirect`, `br_table`, `memory.size`/`grow`, `memory.copy`/`fill`, `__wasm_call_ctors`) + `PTWKR01` HTTP envelope and `env.petard_*` Workers host imports.
  - Added `scripts/build_wasm_workers.sh` and verified a real **Blood-to-Wasm** HTTP+KV worker (`blood_worker.wasm`, `8.8 KB`) end-to-end inside a live 3-tier **`bloodbal → petard → bloodkey`** stack!
- **Workers Lua Builtins (`guests/runtimes/lua_guest.c`):**
  - Added `req_method()`, `req_path()`, `req_body()`, `tonumber()`, and `http_get(url)` via the backwards-compatible `PTWKR01` envelope.

### Fixed
- **AMD-V (SVM) + Intel VT-x Deterministic Page Fault Decoding (`pkg/hv/c/petard_hv_linux.c`):**
  - Installed a read-only/exec trap page (`0x03fff000`) with a 14-byte `#PF` IDT stub and pre-accessed 3-entry GDT (`0x9B`/`0x93`), ensuring exact `CR2`, `RIP`, and hardware `I/D` (`insn_abort` vs `data_abort`) reporting on both Intel VT-x and AMD-V KVM hosts.

## [0.1.1] - 2026-12-28

### Fixed
- **Linux x86_64 `/dev/kvm` Hardware Virtualization:**
  - Added `sdk/petard_linux.ld` deterministic 16 KB W^X ELF64 linker script (`>= 0x20000`) for freestanding Linux guests.
  - Configured `KVM_SET_TSS_ADDR`, `KVM_SET_IDENTITY_MAP_ADDR`, valid Intel VT-x `TR`/`LDT` segments, writable hardware page-table backing (unmapped in guest VA), and `KVM_SET_CPUID2` (from `KVM_GET_SUPPORTED_CPUID`) so `EFER.NXE` and `CR4.OSFXSR` validate cleanly.
  - Verified all **28/28** hardware microVM probes (13 native/hostile, 7 daemon/KV/SSRF/TUI, 8 Lua & Wasm) green on live `ubuntu-24.04` `/dev/kvm` CI (`110.4 µs` P50 warm snapshot restore under nested virtualization).
- **Blood Edge Workers Roadmap:** Updated `ROADMAP.md` and `README.md` with the lightweight pure-Blood Cloudflare Workers-style stack (`bloodbal` + `petard` + `bloodkey`).

## [0.1.0] - 2026-12-28

### Added
- **Hardware Nano-VMM (`pkg/hv` + `pkg/abi`):**
  - Native Apple Silicon ARM64 backend via `Hypervisor.framework` (`Stage-2` W^X/NX, `HVC #0x051B` hypercalls, cancelable `hv_vcpus_exit` watchdog pthread, vCPU + writable-RAM snapshots).
  - Native Linux `/dev/kvm` x86_64 backend with 4 KB hardware page tables (W^X/NX, unmapped guard pages, `OUT 0x51B` hypercalls, `CR2`/`RIP` fault decoding, `SIGUSR1` watchdog).
- **Pure-Blood W^X Loader (`pkg/loader`):**
  - Zero-FFI ELF64, Mach-O 64-bit, and flat binary loader enforcing hardware W^X, 16 KB alignment, overlap rejection, null-guard protection, and unmapped 64 KB guard gaps around heap and stack.
- **Embeddable Runtime & Capabilities (`pkg/policy`, `pkg/snapshot`, `pkg/petard`):**
  - Default-deny capability policy (`clock`, `random`, `kv`, `http`), cumulative wall-clock timeout accounting, hypercall/output/log budgets, and sub-millisecond in-memory snapshot restore (`23.5 µs` P50 warm restore+run on Apple Silicon).
  - Host-side KV store and domain-allowlisted HTTP/1.1 egress with host-side secret header injection and SSRF protection.
- **Daemon, CLI & Live Dashboard (`pkg/daemon`, `app/petard`):**
  - Commands: `check-hv`, `inspect`, `run`, `lua`, `wasm`, `bench`, `daemon`, `top` / `--tui`.
  - Pre-warmed snapshot HTTP/1.1 daemon (`/health`, `/v1/run`, `/v1/metrics`, `/v1/snapshot/reset`).
- **Freestanding Guest SDK & Runtimes (`sdk/`, `guests/`):**
  - Single-header zero-libc C guest SDK (`sdk/petard_guest.h`) with ARM64 and x86_64 hypercall stubs.
  - Embedded freestanding Lua-subset VM (`guests/runtimes/lua_guest.c`) and WebAssembly 1.0 MVP interpreter (`guests/runtimes/wasm_guest.c`).
  - 28-probe automated conformance & hostile hardware isolation test suite (`tools/conformance/`).
- **CI & Releases:**
  - Dual-OS GitHub Actions CI (`macos-15` + `ubuntu-24.04` with Linux KVM validation) and tagged release workflow.
