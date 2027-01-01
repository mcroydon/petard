# petard

> *"For 'tis the sport to have the enginer hoist with his own petard."*

**Petard** is a sub-millisecond, OS-less, hardware-isolated **nano-VMM** written in **Blood `0.0.30`** (MIT licensed, zero `unsafe` in Blood), inspired by Microsoft Hyperlight.

Instead of booting a full Linux kernel, rootfs, or virtualized PCI/virtio devices, Petard loads freestanding native binaries (ELF64, Mach-O 64-bit, or flat binary) — or embedded freestanding **Lua** and **WebAssembly / WASI Preview 1** runtimes — directly into hardware-virtualized guest memory via **Apple Silicon `Hypervisor.framework`** (macOS ARM64) and **Linux `/dev/kvm`** (x86_64 & ARM64), restoring clean guest state in **`~9 µs` P50** via hardware dirty-page incremental snapshots.

## Key Capabilities

- **Hardware-Isolated Multi-Runtime Execution:** Freestanding native C/ELF64/Mach-O, **WebAssembly 1.0 & WASI Preview 1** (`wasi_snapshot_preview1` with off-stack execution frames, running Blood-to-Wasm & unmodified WASI modules), and **expanded Lua** (tables, `string.*`, `table.*`, `math.*`, native `json.encode`/`json.decode`, `random_hex`, step-gas DoS budget).
- **Dirty-Page Incremental Snapshots:** Linux `KVM_GET_DIRTY_LOG` and Apple Silicon HVF stage-2 write-protect dirty bitmaps with coalesced `hv_vm_protect`, restoring only mutated guest pages (`~9 µs` P50).
- **Multi-Core MicroVM Pools & Lock-Free SHM IPC:** In-process N-VM hardware pool on Linux `/dev/kvm` (`DirectRuntime.load_pool`) and lock-free C11 atomic `mmap` shared-memory ring IPC (`hv.ShmChannel`) on macOS Apple Silicon HVF.
- **Capability-Gated In-VM Storage & Egress:** Default-deny per-app policies governing direct host KV (`bloodkey`), S3/R2 object storage (`b4`), serverless SQLite (`bloodrow`), and SSRF/IMDS-hardened HTTP egress with host-side secret injection — in both embedded `DirectRuntime` ([`bloodmist`](https://github.com/mcroydon/bloodmist)) and standalone `petard daemon` (`--kv-backend`, `--r2-backend`, `--sql-backend`).
- **Audited Hypervisor Boundary:** Hardened against SHM TOCTOU, GPA overflows, Wasm/Lua memory escapes, infinite loops, and hostile hypercalls — verified by an 11-probe red-team security suite (see [SECURITY.md](SECURITY.md)).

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
|  pkg/snapshot  Dirty-page incremental snapshots (~9 us P50 reset)      |
|  pkg/petard    Embeddable Sandbox + KV, R2, SQL & secret HTTP bridge |
|  pkg/daemon    Pre-warmed multi-app HTTP/1.1 daemon + DirectRuntime  |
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

# Start multi-app Workers daemon (Lua + Blood-to-Wasm + WASI + native) with 4 hardware VM workers + KV/R2/SQL backends
./scripts/build_wasm_workers.sh
./target/petard daemon --config examples/workers/workers.toml --workers 4 \
  --kv-backend bloodkey://127.0.0.1:6379 \
  --r2-backend http://127.0.0.1:9000 \
  --sql-backend http://127.0.0.1:8200 \
  --port 8477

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

`petard` powers the hardware-isolated compute layer of the pure-Blood Cloudflare Workers stack ([`bloodmist`](https://github.com/mcroydon/bloodmist)), uniting [`bloodbal`](https://github.com/mcroydon/bloodbal) (HTTP/2 & AWS-LC TLS 1.3 ingress), **`petard`** (HVF/KVM microVMs with WASI Preview 1, dirty-page snapshots, and multi-core pools), [`bloodkey`](https://github.com/mcroydon/bloodkey) (Valkey KV & Streams), [`b4`](https://github.com/mcroydon/b4) (4+2 RS R2/S3), [`bloodrow`](https://github.com/mcroydon/bloodrow) (serverless SQLite 3 / D1), and [`bloodpact`](https://github.com/mcroydon/bloodpact) (VSR+PAR consensus):

- [ROADMAP.md](ROADMAP.md) — shipped milestones (`v0.1`–`v0.3.12`: multi-app/port routing, multi-worker HVF/KVM pools & SHM IPC, WASI Preview 1, dirty-page incremental snapshots, in-VM KV/R2/SQL hostcalls, and hypervisor security audit) and future work
- [SECURITY.md](SECURITY.md) — threat model, hardware isolation boundaries, and 11-probe red-team / hostile guest coverage
- [CHANGELOG.md](CHANGELOG.md) — release history

## License

MIT — Copyright (c) 2026 Matt Croydon. See [LICENSE](LICENSE).
