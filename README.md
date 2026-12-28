# petard

> *"For 'tis the sport to have the enginer hoist with his own petard."*

**Petard** is a sub-millisecond, OS-less, hardware-isolated **nano-VMM** written in **Blood `0.0.25`** (MIT licensed), inspired by Microsoft Hyperlight.

Instead of booting a full Linux kernel, rootfs, or virtualized PCI/virtio devices, Petard loads freestanding native binaries (ELF64, Mach-O 64-bit, or flat binary) — or embedded freestanding **Lua** and **WebAssembly** runtimes — directly into hardware-virtualized guest memory via **Apple Silicon `Hypervisor.framework`** (macOS ARM64) and **Linux `/dev/kvm`** (x86_64 & ARM64).

## Real Measured Performance (Apple Silicon ARM64, `Hypervisor.framework`)

Measured directly with `petard bench` using real hardware microVMs (`1360 KB` mapped RAM, `1280 KB` writable snapshot, strict hardware W^X + unmapped guard pages):

| Workload | Cold Boot (`create` + W^X map + `run` + `destroy`) | Warm Snapshot (`restore` + `run`) | Warm Throughput (1 core) |
|---|---:|---:|---:|
| `hello.bin` (native ARM64) | **122 µs** P50 (`7,023` VMs/s) | **23.5 µs** P50 / **36.0 µs** P99 | **41,384 runs/sec** |
| `echo_upper.bin` (heap I/O) | **92 µs** P50 (`9,467` VMs/s) | **30.6 µs** P50 / **47.0 µs** P99 | **31,619 runs/sec** |
| `sha256.bin` (SHA-256 compute) | **99 µs** P50 (`8,470` VMs/s) | **31.4 µs** P50 / **47.8 µs** P99 | **30,908 runs/sec** |
| `petard daemon` (100x HTTP `/v1/run`) | — | **33–37 µs** avg VM / **0.20 ms** end-to-end HTTP | **~4,800 HTTP req/s** |
| `petard daemon --workers 4` (48 mixed: SHA-256 + Lua + Blood-Wasm) | — | **33 ms total** across 4 HVF workers (`0.68 ms`/req) | **~1,450 mixed req/s** |
| `blood_worker.wasm` (Blood compiled to Wasm + KV) | **613 µs** | **~1.0 ms** (`8.8 KB` `.wasm`) | — |
| `lua_guest.bin` (Lua loop + `print`) | **166 µs** P50 (`4,560` VMs/s) | **66.4 µs** P50 / **105.2 µs** P99 | **14,821 runs/sec** |
| `wasm_guest.bin` (`fib(20)` / `write_mem`) | ~150 µs | **46–52 µs** | — |

## Architecture

```
+----------------------------------------------------------------------+
|  Blood Host Runtime (zero unsafe in Blood; minimal C HAL in pkg/hv)  |
|                                                                      |
|  pkg/loader    Pure-Blood ELF64 + Mach-O 64 + Raw W^X loader         |
|  pkg/policy    Default-deny caps, RAM/time/hypercall/output budgets  |
|  pkg/snapshot  In-memory vCPU + writable-RAM snapshots (~25 us reset)|
|  pkg/petard    Embeddable Sandbox library + KV & secret HTTP bridge  |
|  pkg/daemon    Pre-warmed snapshot HTTP/1.1 server + /v1/metrics     |
|  app/petard    CLI: check-hv, inspect, run, lua, wasm, bench, top    |
+---------------------------------+------------------------------------+
                                  | 7 hypercalls only (HVC #0x051B / OUT 0x51B)
                                  | Zero emulated devices · Zero guest OS
+---------------------------------v------------------------------------+
|  Hardware Virtualization Boundary (Apple HVF Stage-2 / Linux KVM)    |
|                                                                      |
|  0x0000_0000 .. 0x0001_0000  [---] 64 KB unmapped null-deref guard   |
|  0x0001_0000 .. 0x0002_0000  [R--] 64 KB read-only BootInfo page     |
|  0x0002_0000 ..              [R-X] Guest code (hardware W^X)         |
|                              [RW-] Guest data/BSS (if present, NX)   |
|                              [---] 64 KB unmapped guard gap          |
|                              [RW-] Guest heap (default 1 MB, NX)     |
|                              [---] 64 KB unmapped stack guard        |
|                              [RW-] Guest stack (default 256 KB, NX)  |
+----------------------------------------------------------------------+
```

## Quick Start

### 1. Build Petard & Sign for Hypervisor.framework (macOS)

```bash
blood build petard_cli.main -o target/petard
./scripts/sign-macos.sh target/petard   # adds com.apple.security.hypervisor entitlement
./target/petard check-hv
```

On Linux (`/dev/kvm`), no codesigning step is needed:

```bash
blood build petard_cli.main -o target/petard
./target/petard check-hv
```

### 2. Compile Freestanding Guests (Zero External Cross-Compiler)

```bash
./scripts/build_guests.sh
```

### 3. Run Native, Lua, and WebAssembly Guests in Hardware MicroVMs

```bash
# Inspect W^X memory layout of a guest image
./target/petard inspect target/guests/hello.bin

# Run native freestanding C guests
./target/petard run target/guests/hello.bin
./target/petard run target/guests/echo_upper.bin --input "hoist with his own petard"
./target/petard run target/guests/sha256.bin --input "petard"

# Run untrusted Lua inside a hardware microVM
./target/petard lua -e 'function fib(n) if n <= 1 then return n end return fib(n-1)+fib(n-2) end print("fib(15)=" .. fib(15))'

# Run a standard WebAssembly 1.0 module inside a hardware microVM
./target/petard wasm my_module.wasm

# Capability-gated host KV + allowlisted HTTP egress with host-side secret injection
./target/petard run target/guests/kv_http_demo.bin \
  --allow-kv \
  --allow-http-host 127.0.0.1:9000 \
  --secret X-Api-Key=super-secret-value \
  --input http://127.0.0.1:9000/v1/echo

# Benchmark cold-boot and sub-millisecond warm snapshot restore
./target/petard bench target/guests/sha256.bin --cold-iters 50 --iters 2000

# Start multi-app Workers daemon (Lua + Blood-to-Wasm + native) with 4 hardware VM workers + bloodkey KV
./scripts/build_wasm_workers.sh
./target/petard daemon --config examples/workers/workers.toml --workers 4 --kv-backend bloodkey://127.0.0.1:6379 --port 8477

# Or listen on a Unix domain socket and attach live terminal dashboard
./target/petard daemon --config examples/workers/workers.toml --unix /tmp/petard.sock
./target/petard top --unix /tmp/petard.sock
```

## Security & Conformance Suite

Run all unit tests, lint checks, and 40 real hardware microVM probes (including 8 hostile escape/DoS guests, SSRF/IMDS egress blocking, hostile Lua/Wasm tests, Unix sockets, 4-worker pool concurrency, and the live 3-tier `bloodbal → petard (blood_worker.wasm) → bloodkey` stack):

```bash
blood check && blood lint && blood test
python3 tools/conformance/security_probe.py       # 13/13 native & hostile hardware traps
python3 tools/conformance/daemon_egress_probe.py  # 7/7 KV, secret-injected HTTP, daemon & TUI
python3 tools/conformance/runtimes_probe.py       # 8/8 Lua & Wasm inside hardware microVMs
python3 tools/conformance/workers_stack_probe.py  # 12/12 multi-app, blood.wasm, bloodkey, unix & 4-worker pool
```

## Roadmap, Security & Changelog

`petard` stays laser-focused on **sub-millisecond hardware-isolated execution** — evolving toward a self-hosted **Cloudflare Workers-style stack in pure Blood** combining [`bloodbal`](https://github.com/mcroydon/bloodbal) (HTTP ingress & routing), **`petard`** (multi-worker pools, multi-app/port routing, WASI-HTTP & Blood/Wasm/Lua workers), and [`bloodkey`](https://github.com/mcroydon/bloodkey) (KV, cache, Pub/Sub & Streams state):

- [ROADMAP.md](ROADMAP.md) — planned milestones (`v0.2.0` multi-app/port routing, multi-worker pools & `bloodkey` KV bridge, `v0.3.0` Blood-to-Wasm workers & WASI-HTTP, `v0.4.0` unified Blood Edge Stack)
- [SECURITY.md](SECURITY.md) — threat model, hardware isolation boundaries, and hostile probe coverage
- [CHANGELOG.md](CHANGELOG.md) — release history

## License

MIT — Copyright (c) 2026 Matt Croydon. See [LICENSE](LICENSE).
