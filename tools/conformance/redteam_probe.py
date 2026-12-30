#!/usr/bin/env python3
"""Adversarial red-team probe suite verifying Petard v0.3.10 hypervisor, Wasm/WASI, and Lua boundary fixes."""

import json
import os
import subprocess
import sys
import tempfile
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
PETARD = os.path.join(ROOT, "target", "petard")
GUESTS = os.path.join(ROOT, "target", "guests")


def uleb(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def sec(sec_id, payload):
    return bytes([sec_id]) + uleb(len(payload)) + payload


def build_wasm(types, func_type_idxs, code_bodies, imports=None, mem_pages=1, exports=None, data_segs=None):
    out = bytearray(b"\x00asm\x01\x00\x00\x00")
    if types:
        p = bytearray(uleb(len(types)))
        for params, results in types:
            p.append(0x60)
            p.extend(uleb(len(params)))
            p.extend(params)
            p.extend(uleb(len(results)))
            p.extend(results)
        out.extend(sec(1, bytes(p)))
    if imports:
        p = bytearray(uleb(len(imports)))
        for mod, name, tidx in imports:
            mb, nb = mod.encode(), name.encode()
            p.extend(uleb(len(mb)) + mb + uleb(len(nb)) + nb + bytes([0x00]) + uleb(tidx))
        out.extend(sec(2, bytes(p)))
    if func_type_idxs:
        p = bytearray(uleb(len(func_type_idxs)))
        for ti in func_type_idxs:
            p.extend(uleb(ti))
        out.extend(sec(3, bytes(p)))
    out.extend(sec(5, bytes([1, 0]) + uleb(mem_pages)))
    if exports:
        p = bytearray(uleb(len(exports)))
        for name, fidx in exports:
            nb = name.encode()
            p.extend(uleb(len(nb)) + nb + bytes([0x00]) + uleb(fidx))
        out.extend(sec(7, bytes(p)))
    if code_bodies:
        p = bytearray(uleb(len(code_bodies)))
        for body in code_bodies:
            b = bytes([0x00]) + body + bytes([0x0B])
            p.extend(uleb(len(b)) + b)
        out.extend(sec(10, bytes(p)))
    if data_segs:
        p = bytearray(uleb(len(data_segs)))
        for off, raw in data_segs:
            p.extend(bytes([0x00, 0x41]) + uleb(off) + bytes([0x0B]) + uleb(len(raw)) + raw)
        out.extend(sec(11, bytes(p)))
    return bytes(out)


def run_guest_bytes(guest_name, payload, extra_args=None, timeout_sec=5.0):
    img = os.path.join(GUESTS, f"{guest_name}.bin")
    with tempfile.NamedTemporaryFile(delete=False) as tf:
        tf.write(payload)
        in_path = tf.name
    try:
        cmd = [PETARD, "run", img, "--input-file", in_path, "--json"] + (extra_args or [])
        t0 = time.monotonic()
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_sec)
        ms = (time.monotonic() - t0) * 1000.0
        data = json.loads(proc.stdout.strip().splitlines()[-1])
        return proc.returncode, data, ms
    finally:
        os.unlink(in_path)


def main():
    results = []

    def check(name, cond, detail=""):
        results.append((name, cond, detail))
        print(f"[{'PASS' if cond else 'FAIL'}] {name}" + (f" -- {detail}" if detail else ""))

    # 1. Wasm: out-of-bounds local.get 500 must abort cleanly (no C stack read)
    w_oob_local = build_wasm(
        types=[([], [])],
        func_type_idxs=[0],
        code_bodies=[bytes([0x20]) + uleb(500) + bytes([0x1A])],
        exports=[("_start", 0)],
    )
    rc, d, _ = run_guest_bytes("wasm_guest", w_oob_local)
    check("wasm:oob_local_get_abort", rc != 0 and "bad local idx" in d["status"], d["status"])

    # 2. Wasm: out-of-bounds global.set 999 must abort cleanly (no .bss overwrite)
    w_oob_global = build_wasm(
        types=[([], [])],
        func_type_idxs=[0],
        code_bodies=[bytes([0x41, 0x2A, 0x24]) + uleb(999)],
        exports=[("_start", 0)],
    )
    rc, d, _ = run_guest_bytes("wasm_guest", w_oob_global)
    check("wasm:oob_global_set_abort", rc != 0 and "bad global idx" in d["status"], d["status"])

    # 3. Wasm: deeply nested blocks (>64) must abort cleanly (no C blocks[] stack overflow)
    deep_body = (b"\x02\x40" * 70) + (b"\x0B" * 70)
    w_deep_blk = build_wasm(
        types=[([], [])],
        func_type_idxs=[0],
        code_bodies=[deep_body],
        exports=[("_start", 0)],
    )
    rc, d, _ = run_guest_bytes("wasm_guest", w_deep_blk)
    check("wasm:block_stack_overflow_abort", rc != 0 and "block stack overflow" in d["status"], d["status"])

    # 4. Wasm: memory.grow(-1) 32-bit wraparound must return -1 (not shrink/wrap)
    # returns i32 from memory.grow(0xFFFFFFFF)
    w_memgrow_wrap = build_wasm(
        types=[([], [0x7F])],
        func_type_idxs=[0],
        code_bodies=[bytes([0x41, 0x7F, 0x40, 0x00])],
        exports=[("_start", 0)],
    )
    rc, d, _ = run_guest_bytes("wasm_guest", w_memgrow_wrap)
    check(
        "wasm:memory_grow_wrap_denied",
        rc == 0 and d["ok"] and d.get("output", "").strip() == "-1",
        f"status={d['status']} out={d.get('output')!r}",
    )

    # 5. Wasm: i32.div_s(INT32_MIN, -1) must trap cleanly instead of hardware #DE SIGFPE
    # -2147483648 in signed LEB128 = 80 80 80 80 78
    w_div_trap = build_wasm(
        types=[([], [0x7F])],
        func_type_idxs=[0],
        code_bodies=[bytes([0x41, 0x80, 0x80, 0x80, 0x80, 0x78, 0x41, 0x7F, 0x6D])],
        exports=[("_start", 0)],
    )
    rc, d, _ = run_guest_bytes("wasm_guest", w_div_trap)
    check("wasm:i32_div_intmin_trap", rc != 0 and "div trap" in d["status"], d["status"])

    # 6. WASI fd_write iov flood (iovs_len=50000) must return WASI_EINVAL (28), not DoS
    w_wasi_iov = build_wasm(
        types=[([0x7F, 0x7F, 0x7F, 0x7F], [0x7F]), ([], [0x7F])],
        imports=[("wasi_snapshot_preview1", "fd_write", 0)],
        func_type_idxs=[1],
        code_bodies=[bytes([0x41, 0x01, 0x41, 0x00, 0x41]) + uleb(50000) + bytes([0x41, 0x10, 0x10, 0x00])],
        exports=[("_start", 1)],
    )
    rc, d, ms = run_guest_bytes("wasm_guest", w_wasi_iov)
    check(
        "wasi:fd_write_iov_flood_einval",
        rc == 0 and d["ok"] and d.get("output", "").strip() == "28" and ms < 1000.0,
        f"out={d.get('output')!r} ms={ms:.1f}",
    )

    # 7. WASI random_get without --allow-random must be killed by default-deny policy
    w_wasi_rand = build_wasm(
        types=[([0x7F, 0x7F], [0x7F]), ([], [0x7F])],
        imports=[("wasi_snapshot_preview1", "random_get", 0)],
        func_type_idxs=[1],
        code_bodies=[bytes([0x41, 0x10, 0x41, 0x10, 0x10, 0x00])],
        exports=[("_start", 1)],
    )
    rc, d, _ = run_guest_bytes("wasm_guest", w_wasi_rand)
    check("wasi:random_get_default_deny", rc != 0 and "unauthorized_host_call" in d["status"], d["status"])

    # 8. Lua: infinite recursion bomb -> clean guest_abort (recursion limit)
    lua_rec = b"function f(n) return f(n + 1) end\nf(1)\n"
    rc, d, ms = run_guest_bytes("lua_guest", lua_rec)
    check("lua:recursion_limit_abort", rc != 0 and "recursion limit" in d["status"], f"{d['status']} ({ms:.1f}ms)")

    # 9. Lua: deep expression nesting -> clean guest_abort (expr nesting limit)
    lua_nest = (b"(" * 90) + b"1" + (b")" * 90) + b"\n"
    rc, d, ms = run_guest_bytes("lua_guest", lua_nest)
    check("lua:expr_nesting_limit_abort", rc != 0 and "expr nesting limit" in d["status"], f"{d['status']} ({ms:.1f}ms)")

    # 10. Lua: infinite while loop -> deterministic step-gas abort (even with 5s watchdog!)
    lua_loop = b"local i = 0\nwhile true do i = i + 1 end\n"
    rc, d, ms = run_guest_bytes("lua_guest", lua_loop, ["--timeout-ms", "2000"])
    check(
        "lua:infloop_step_gas_abort",
        rc != 0 and "step limit exceeded" in d["status"] and ms < 1000.0,
        f"{d['status']} ({ms:.1f}ms)",
    )

    # 11. Lua: exponential string concat bomb -> clean guest_abort (string too large)
    lua_str = b'local s = "AAAAAAAAAAAAAAAA"\nfor i = 1, 20 do s = s .. s end\n'
    rc, d, ms = run_guest_bytes("lua_guest", lua_str)
    check("lua:string_concat_bomb_abort", rc != 0 and "string too large" in d["status"], f"{d['status']} ({ms:.1f}ms)")

    passed = sum(1 for _, ok, _ in results if ok)
    total = len(results)
    print(f"\nSummary: {passed}/{total} red-team boundary probes passed")
    sys.exit(0 if passed == total else 1)


if __name__ == "__main__":
    main()
