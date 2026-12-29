# Security Policy & Threat Model

## Isolation Architecture

Petard isolates untrusted guest workloads using **CPU hardware virtualization** (ARM64 Stage-2 translation via Apple `Hypervisor.framework` on macOS; Intel VT-x/EPT or AMD-V/NPT via `/dev/kvm` on Linux):

1. **Zero Guest OS / Zero Emulated Devices:** Guests have no virtual NIC, no virtual disk, no VirtIO queues, no PCI bus, and no guest kernel. The entire host-facing ABI consists of 7 hypercalls (`EXIT`, `WRITE_OUT`, `READ_IN`, `INPUT_LEN`, `HOST_CALL`, `ABORT`, `LOG`).
2. **Hardware W^X & Guard Pages:** `pkg/loader` refuses any ELF64 or Mach-O 64 segment requesting both write and execute permissions (`PF_W | PF_X` / `VM_PROT_WRITE | VM_PROT_EXECUTE`), refuses segments overlapping the 64 KB null guard (`0x0..0x10000`) or read-only `BootInfo` page (`0x10000..0x20000`), and inserts unmapped 64 KB guard gaps between image, heap, and stack.
3. **Hard Wall-Clock Watchdog:** Every `hv_vcpu_run` / `KVM_RUN` invocation is bounded by an out-of-band watchdog thread (`hv_vcpus_exit` on macOS, `pthread_kill(SIGUSR1)` on Linux) and cumulative monotonic clock accounting across hypercalls so guests cannot stretch their deadline.
4. **Default-Deny Host Capabilities:** Clock, CSPRNG, KV store, and HTTP egress are all disabled by default. HTTP egress validates strict host allowlists before DNS/connect, rejects CRLF/userinfo injection, blocks `https://` unless routed through an audited TLS proxy, and injects configured secret headers host-side so guest memory never contains credentials.
5. **Validated Host Memory Access:** Every guest pointer passed to a hypercall is checked against the VM's mapped region table and R/W permissions with wraparound checks before any host read/write.

## Automated Hostile Probe Coverage

`tools/conformance/security_probe.py` and `tools/conformance/runtimes_probe.py` continuously verify:
- Infinite CPU loop watchdog termination (native, Lua, and Wasm)
- Null-pointer dereference Stage-2 Data Abort
- Stack overflow into unmapped guard Stage-2 Data Abort
- Code overwrite (W^X) Stage-2 Data Abort
- Heap shellcode execution (NX) Stage-2 Instruction Abort
- Out-of-bounds GPA hypercall rejection
- Stdout output flood cap enforcement
- Unauthorized host RPC default-deny
- AWS IMDS (`169.254.169.254`) SSRF host-allowlist blocking
- Wasm linear memory out-of-bounds trap

## Status

Petard is an experimental systems project built on Blood `0.0.26`. It has not yet undergone an independent third-party security audit; treat it accordingly for production multi-tenant deployments.
