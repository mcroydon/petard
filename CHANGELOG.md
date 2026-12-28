# Changelog

All notable changes to `petard` are documented in this file.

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
