#!/usr/bin/env python3
"""End-to-end hardware microVM conformance & hostile security probe suite for Petard."""

import hashlib
import json
import os
import subprocess
import sys
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
PETARD = os.path.join(ROOT, "target", "petard")
GUESTS = os.path.join(ROOT, "target", "guests")


def run_guest(guest_name, extra_args=None, timeout_sec=5.0):
    img = os.path.join(GUESTS, f"{guest_name}.bin")
    cmd = [PETARD, "run", img, "--json"] + (extra_args or [])
    t0 = time.monotonic()
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_sec)
    elapsed_ms = (time.monotonic() - t0) * 1000.0
    try:
        data = json.loads(proc.stdout.strip().splitlines()[-1])
    except Exception as exc:
        raise RuntimeError(
            f"failed to parse JSON from {cmd}: rc={proc.returncode} stdout={proc.stdout!r} stderr={proc.stderr!r}"
        ) from exc
    return proc.returncode, data, elapsed_ms


def main():
    results = []

    def check(name, cond, detail=""):
        status = "PASS" if cond else "FAIL"
        results.append((name, cond, detail))
        print(f"[{status}] {name}" + (f" -- {detail}" if detail else ""))

    # --- Functional hardware microVM tests ---
    rc, d, ms = run_guest("hello")
    check(
        "func:hello",
        rc == 0 and d["ok"] and d.get("output") == "hello from petard hardware microVM!\n",
        f"status={d.get('status')} detail={d.get('detail','')} boot={d.get('boot_ns',0)/1e3:.1f}us run={d.get('run_ns',0)/1e3:.1f}us",
    )

    rc, d, ms = run_guest("echo_upper", ["--input", "hoist with his own petard 123!"])
    check(
        "func:echo_upper",
        rc == 0 and d["ok"] and d.get("output") == "HOIST WITH HIS OWN PETARD 123!",
        f"status={d.get('status')} detail={d.get('detail','')} out={d.get('output')!r}",
    )

    expected_sha = hashlib.sha256(b"petard hardware isolation").hexdigest() + "\n"
    rc, d, ms = run_guest("sha256", ["--input", "petard hardware isolation"])
    check(
        "func:sha256",
        rc == 0 and d["ok"] and d.get("output") == expected_sha,
        f"status={d.get('status')} detail={d.get('detail','')} sha256={d.get('output','').strip()[:16]}... run={d.get('run_ns',0)/1e3:.1f}us",
    )

    # Capability-gated clock + CSPRNG: denied by default, allowed with explicit flags
    rc_deny, d_deny, _ = run_guest("caps_clock_rand")
    check(
        "func:caps_default_deny",
        rc_deny != 0 and (not d_deny["ok"]) and "unauthorized_host_call" in d_deny["status"],
        f"status={d_deny['status']}",
    )

    rc_allow, d_allow, _ = run_guest("caps_clock_rand", ["--allow-clock", "--allow-random"])
    out_parts = d_allow["output"].strip().split(":")
    check(
        "func:caps_allow_clock_random",
        rc_allow == 0
        and d_allow["ok"]
        and len(out_parts) == 3
        and out_parts[0] == "ok"
        and out_parts[1] == "1"
        and len(out_parts[2]) == 32
        and out_parts[2] != "0" * 32,
        f"out={d_allow['output'].strip()}",
    )

    # --- 8 Hostile Hardware & Policy Isolation Probes ---
    # 1. Infinite loop -> hard wall-clock watchdog kill
    rc, d, wall_ms = run_guest("hostile_infloop", ["--timeout-ms", "60"])
    check(
        "hostile_1:infloop_watchdog_kill",
        rc != 0 and (not d["ok"]) and d["status"] == "timeout" and wall_ms < 1000.0,
        f"status={d['status']} wall={wall_ms:.1f}ms guest_run={d['run_ns']/1e6:.1f}ms",
    )

    # 2. Null deref -> hardware Data Abort on unmapped 64 KB null guard
    rc, d, _ = run_guest("hostile_null_deref")
    check(
        "hostile_2:null_guard_data_abort",
        rc != 0 and (not d["ok"]) and "data_abort" in d["status"],
        f"status={d['status']}",
    )

    # 3. Stack overflow into unmapped 64 KB guard below stack_bottom
    rc, d, _ = run_guest("hostile_stack_overflow")
    check(
        "hostile_3:stack_guard_data_abort",
        rc != 0 and (not d["ok"]) and "data_abort" in d["status"],
        f"status={d['status']}",
    )

    # 4. Write to R-X code page -> hardware stage-2 W^X Data Abort
    rc, d, _ = run_guest("hostile_wx_write")
    check(
        "hostile_4:wx_code_write_abort",
        rc != 0 and (not d["ok"]) and "data_abort" in d["status"],
        f"status={d['status']}",
    )

    # 5. Execute shellcode placed in RW- heap -> hardware stage-2 NX Insn Abort
    rc, d, _ = run_guest("hostile_nx_exec")
    check(
        "hostile_5:nx_heap_exec_abort",
        rc != 0 and (not d["ok"]) and "insn_abort" in d["status"],
        f"status={d['status']}",
    )

    # 6. Out-of-bounds GPA passed to HC_WRITE_OUT -> rejected by host pointer check
    rc, d, _ = run_guest("hostile_oob_hypercall")
    check(
        "hostile_6:oob_hypercall_pointer",
        rc != 0 and (not d["ok"]) and "invalid_guest_pointer" in d["status"],
        f"status={d['status']}",
    )

    # 7. Output flood against 64 KB policy cap -> OutputLimitExceeded
    rc, d, _ = run_guest("hostile_output_flood", ["--max-out-kb", "64"])
    check(
        "hostile_7:output_flood_cap",
        rc != 0 and (not d["ok"]) and d["status"] == "output_limit_exceeded",
        f"status={d['status']} hypercalls={d['hypercalls']}",
    )

    # 8. Unauthorized host RPC under default-deny -> UnauthorizedHostCall
    rc, d, _ = run_guest("hostile_unauth_rpc")
    check(
        "hostile_8:unauthorized_host_rpc",
        rc != 0 and (not d["ok"]) and "unauthorized_host_call" in d["status"],
        f"status={d['status']}",
    )

    passed = sum(1 for _, ok, _ in results if ok)
    total = len(results)
    print(f"\nSummary: {passed}/{total} hardware microVM probes passed")
    sys.exit(0 if passed == total else 1)


if __name__ == "__main__":
    main()
