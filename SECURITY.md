# Petard Security Model & Hypervisor Boundary Audit

**Petard** executes untrusted WebAssembly (`.wasm`), Lua, and freestanding native worker code inside **hardware-virtualized microVMs** (`Hypervisor.framework` on Apple Silicon ARM64, `/dev/kvm` on Linux x86_64 and ARM64) with a minimal, default-deny host Trusted Computing Base (TCB).

## 1. Threat Model

### Trusted Computing Base (TCB)
1. **Host OS kernel & hardware hypervisor** (Apple Silicon EL2 stage-2 MMU / Linux KVM EPT/NPT + x86_64 4 KB hardware page tables).
2. **Hypervisor C shim** (`pkg/hv/c/petard_hv_macos.c`, `pkg/hv/c/petard_hv_linux.c`, `pkg/hv/c/petard_shm.c`) — ~1,700 LOC total; zero device emulation (`virtio`, PCI, network cards, block devices, or ACPI).
3. **Pure-Blood W^X loader & policy enforcer** (`pkg/loader`, `pkg/policy`, `pkg/petard/petard.blood`) — zero `unsafe` Blood code; enforces 64 KB unmapped guard pages around `0x0`, code/data, heap, and stack, plus strict hardware `W^X` (`R-X` code, `RW-` NX data/heap/stack).
4. **7-Hypercall Guest/Host ABI** (`pkg/abi/abi.blood`): `EXIT`, `WRITE_OUT`, `READ_IN`, `HOST_CALL`, `ABORT`, `LOG`, `INPUT_LEN`.

### Untrusted Inputs
- Arbitrary user-supplied `.wasm` modules, Lua scripts, and native guest binaries.
- Arbitrary HTTP request headers, query strings, bodies, and URLs passed to workers.
- All guest physical addresses (`gpa`, `len`) and hypercall arguments supplied by a running vCPU.
- Any peer writing to a `MAP_SHARED` worker IPC ring (`petard_shm.c`).

## 2. Defense-in-Depth Layers

| Boundary | Enforcement Mechanism |
| --- | --- |
| **Memory Isolation & W^X** | Hardware stage-2 / 4 KB PTE `R-X` vs `RW-` + `NX`, 64 KB unmapped null/gap/stack guard pages, `gpa + size` overflow rejection before overlap checks. |
| **Hypercall Pointer Safety** | Every guest pointer (`HC_READ_IN`, `HC_WRITE_OUT`, `HC_LOG`, `HC_ABORT`, `HC_HOST_CALL`) is validated against `plan.regions` with overflow-safe bounds and R/W permission checks before touching host memory. |
| **CPU & Resource Budgets** | Hard wall-clock hypervisor watchdog timer (`vCPU` kick / cancel), hypercall count cap (`max_hypercalls`), output & log byte caps, plus deterministic in-guest instruction/step gas and call/expression depth caps in `wasm_guest` and `lua_guest`. |
| **Default-Deny Capabilities** | Clock (`HOST_FN_CLOCK_NS`), CSPRNG (`HOST_FN_RANDOM_BYTES`), KV, R2, SQL, and HTTP egress are denied unless explicitly granted in `SandboxPolicy`. HTTP egress enforces scheme (`http://`), rejects CR/LF/NUL/whitespace/`@` userinfo, enforces an exact host allowlist before DNS/connect, and injects secret headers exclusively host-side. |
| **Shared-Memory IPC (`ShmChannel`)** | Host-private `slot_cap` cached outside `MAP_SHARED`, `O_NOFOLLOW` + regular-file + NUL-byte path validation, and `-EPROTO` rejection on forged request/response lengths. |

## 3. Pre-Internet Audit Findings & Fixes (`v0.3.10`)

The following concrete boundary issues were identified and remediated in `v0.3.10`, and are regression-tested on every CI run by [`tools/conformance/security_probe.py`](tools/conformance/security_probe.py) and [`tools/conformance/redteam_probe.py`](tools/conformance/redteam_probe.py):

1. **SHM `hdr->slot_cap` TOCTOU (`pkg/hv/c/petard_shm.c`):** `submit`, `try_collect`, `poll_req`, and `reply` previously re-read `hdr->slot_cap` from `MAP_SHARED` memory; a compromised peer could inflate `slot_cap` to induce out-of-bounds `memcpy`. **Fix:** Cache `slot_cap` privately in `petard_shm_t` on open/create, validate `[PETARD_SHM_MIN_CAP, PETARD_SHM_MAX_CAP]` + `S_ISREG` + `O_NOFOLLOW` + embedded NUL rejection, and return `-EPROTO` on out-of-range lengths.
2. **64-bit `gpa + size` Wraparound (`petard_hv_macos.c`, `petard_hv_linux.c`):** `petard_hv_map_region` evaluated `(gpa + size) > a0` before checking `gpa + size < gpa`. **Fix:** Reject `gpa + size < gpa` prior to overlap validation on both HVF and KVM.
3. **Host HTTP Egress Request-Line Whitespace (`pkg/petard/petard.blood`):** `contains_crlf` rejected `\r`, `\n`, `\0` in URLs but permitted spaces/tabs. **Fix:** Reject ASCII space (`0x20`) and tab (`0x09`) in egress URLs.
4. **Malicious `.wasm` Module & Interpreter Bounds (`guests/runtimes/wasm_guest.c`):**
   - Added bounds checks on `local.get`/`set`/`tee`, `global.get`/`set`, `block`/`loop`/`if` type index and block stack (`bp >= 64`), `f32`/`f64` immediate EOF, and all binary section/import/export/code/data lengths.
   - Fixed 32-bit `g_mem_pages + delta` wraparound in `memory.grow` and `INT32_MIN / -1` / `INT64_MIN / -1` division traps.
   - Hardened WASI Preview 1 (`iovs_len <= 1024`, overflow-safe `total`, `random_get` 64 KiB cap + host-call status check) and added a deterministic 20M-instruction step budget.
5. **Lua Interpreter Hardening (`guests/runtimes/lua_guest.c`):**
   - Fixed uninitialized stack exposure in `random_hex` if host CSPRNG fails (`raw` zeroed + return value checked).
   - Added recursion depth (`<= 24`), expression nesting (`<= 64`), string concatenation (`<= 64 KiB`), `for`-loop zero-step guard, `INT64_MIN` division/abs guards, and a deterministic 500K-step execution budget.

## 4. Reporting Vulnerabilities

If you discover a VM escape, hypervisor boundary bug, or policy bypass in Petard, please open a private security advisory on GitHub (`mcroydon/petard`).
