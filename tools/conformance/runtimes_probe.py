#!/usr/bin/env python3
"""Phase 3 end-to-end tests: Hardware-isolated Lua and WebAssembly guest runtimes."""

import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
PETARD = os.path.join(ROOT, "target", "petard")


def leb_u32(v):
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def section(sec_id, payload):
    return bytes([sec_id]) + leb_u32(len(payload)) + payload


def build_wasm_fib20():
    """Standard Wasm 1.0 module computing fib(20) = 6765 using loop + locals + br_if."""
    # Type 0: () -> i32
    sec_type = section(1, b"\x01\x60\x00\x01\x7f")
    # Func 0 -> type 0
    sec_func = section(3, b"\x01\x00")
    # Export "main" -> func 0
    sec_exp = section(7, b"\x01\x04main\x00\x00")
    # Locals: 4 x i32 (0:n=20, 1:a=0, 2:b=1, 3:tmp)
    body = bytearray()
    body += b"\x01\x04\x7f"  # 1 group of 4 i32 locals
    body += b"\x41\x14\x21\x00"  # n = 20
    body += b"\x41\x00\x21\x01"  # a = 0
    body += b"\x41\x01\x21\x02"  # b = 1
    body += b"\x03\x40"          # loop (void)
    body += b"\x20\x00\x45"      #   if (n == 0) ...
    body += b"\x04\x40"          #   if (void)
    body += b"\x20\x01\x0f"      #     return a
    body += b"\x0b"              #   end
    body += b"\x20\x01\x20\x02\x6a\x21\x03"  # tmp = a + b
    body += b"\x20\x02\x21\x01"              # a = b
    body += b"\x20\x03\x21\x02"              # b = tmp
    body += b"\x20\x00\x41\x01\x6b\x21\x00"  # n = n - 1
    body += b"\x0c\x00"                      # br 0 (repeat loop)
    body += b"\x0b"              # end loop
    body += b"\x20\x01"          # return a
    body += b"\x0b"              # end func
    sec_code = section(10, b"\x01" + leb_u32(len(body)) + bytes(body))
    return b"\x00asm\x01\x00\x00\x00" + sec_type + sec_func + sec_exp + sec_code


def build_wasm_hello():
    """Standard Wasm 1.0 module with Data segment + imported env.write_mem(ptr, len)."""
    msg = b"hello from wasm inside petard!\n"
    # Type 0: (i32, i32) -> (), Type 1: () -> ()
    sec_type = section(1, b"\x02\x60\x02\x7f\x7f\x00\x60\x00\x00")
    # Import env.write_mem -> func type 0
    sec_imp = section(2, b"\x01\x03env\x09write_mem\x00\x00")
    # Func 1 (local 0) -> type 1
    sec_func = section(3, b"\x01\x01")
    # Export "_start" -> func 1
    sec_exp = section(7, b"\x01\x06_start\x00\x01")
    # Code: call 0 with (ptr=32, len=len(msg))
    body = b"\x00\x41\x20\x41" + leb_u32(len(msg)) + b"\x10\x00\x0b"
    sec_code = section(10, b"\x01" + leb_u32(len(body)) + body)
    # Data: mem 0, offset i32.const 32, end, bytes
    data_seg = b"\x01\x00\x41\x20\x0b" + leb_u32(len(msg)) + msg
    sec_data = section(11, data_seg)
    return b"\x00asm\x01\x00\x00\x00" + sec_type + sec_imp + sec_func + sec_exp + sec_code + sec_data


def build_wasm_infloop():
    """Hostile Wasm module: infinite loop (loop (br 0))."""
    sec_type = section(1, b"\x01\x60\x00\x00")
    sec_func = section(3, b"\x01\x00")
    sec_exp = section(7, b"\x01\x04main\x00\x00")
    body = b"\x00\x03\x40\x0c\x00\x0b\x0b"
    sec_code = section(10, b"\x01" + leb_u32(len(body)) + body)
    return b"\x00asm\x01\x00\x00\x00" + sec_type + sec_func + sec_exp + sec_code


def build_wasm_oob():
    """Hostile Wasm module: out-of-bounds linear memory read."""
    sec_type = section(1, b"\x01\x60\x00\x01\x7f")
    sec_func = section(3, b"\x01\x00")
    sec_exp = section(7, b"\x01\x04main\x00\x00")
    # i32.const 100000 (0x186a0 -> SLEB128: a0 8d 06), i32.load align=2 off=0
    body = b"\x00\x41\xa0\x8d\x06\x28\x02\x00\x0b"
    sec_code = section(10, b"\x01" + leb_u32(len(body)) + body)
    return b"\x00asm\x01\x00\x00\x00" + sec_type + sec_func + sec_exp + sec_code


def run_cmd(args):
    proc = subprocess.run([PETARD] + args, cwd=ROOT, capture_output=True, text=True, timeout=5.0)
    d = json.loads(proc.stdout.strip().splitlines()[-1])
    return proc.returncode, d


def main():
    results = []

    def check(name, cond, detail=""):
        status = "PASS" if cond else "FAIL"
        results.append((name, cond, detail))
        print(f"[{status}] {name}" + (f" -- {detail}" if detail else ""))

    # 1. Lua recursive fib(15) + string concat
    lua_fib = """
function fib(n)
    if n <= 1 then return n end
    return fib(n - 1) + fib(n - 2)
end
print("fib(15)=" .. fib(15))
"""
    rc, d = run_cmd(["lua", "-e", lua_fib, "--json"])
    check(
        "lua:recursive_fib15",
        rc == 0 and d["ok"] and d["output"] == "fib(15)=610\n",
        f"out={d['output'].strip()!r} run={d['run_ns']/1e3:.1f}us",
    )

    # 2. Lua loop + Host KV bridge
    lua_kv = """
local sum = 0
for i = 1, 10 do sum = sum + i end
kv_set("total", tostring(sum))
print("kv=" .. kv_get("total"))
"""
    rc, d = run_cmd(["lua", "-e", lua_kv, "--allow-kv", "--json"])
    check(
        "lua:for_loop_and_kv",
        rc == 0 and d["ok"] and d["output"] == "kv=55\n",
        f"out={d['output'].strip()!r} run={d['run_ns']/1e3:.1f}us",
    )

    # 3. Hostile Lua infinite loop -> hardware watchdog timeout
    rc, d = run_cmd(["lua", "-e", "while true do end", "--timeout-ms", "60", "--json"])
    check(
        "lua:hostile_infloop_timeout",
        rc != 0 and (not d["ok"]) and d["status"] == "timeout",
        f"status={d['status']} run={d['run_ns']/1e6:.1f}ms",
    )

    # 4. Hostile Lua calling clock_ns() under default-deny
    rc, d = run_cmd(["lua", "-e", "print(clock_ns())", "--json"])
    check(
        "lua:default_deny_clock",
        rc != 0 and (not d["ok"]) and "unauthorized_host_call" in d["status"],
        f"status={d['status']}",
    )

    with tempfile.TemporaryDirectory() as td:
        fib_p = os.path.join(td, "fib20.wasm")
        hello_p = os.path.join(td, "hello.wasm")
        loop_p = os.path.join(td, "infloop.wasm")
        oob_p = os.path.join(td, "oob.wasm")
        open(fib_p, "wb").write(build_wasm_fib20())
        open(hello_p, "wb").write(build_wasm_hello())
        open(loop_p, "wb").write(build_wasm_infloop())
        open(oob_p, "wb").write(build_wasm_oob())

        # 5. Wasm fib(20) inside hardware microVM
        rc, d = run_cmd(["wasm", fib_p, "--json"])
        check(
            "wasm:fib20_in_microvm",
            rc == 0 and d["ok"] and d["output"] == "6765\n",
            f"out={d['output'].strip()!r} run={d['run_ns']/1e3:.1f}us",
        )

        # 6. Wasm Data segment + env.write_mem import inside hardware microVM
        rc, d = run_cmd(["wasm", hello_p, "--json"])
        check(
            "wasm:data_segment_write_mem",
            rc == 0 and d["ok"] and d["output"] == "hello from wasm inside petard!\n",
            f"out={d['output'].strip()!r} run={d['run_ns']/1e3:.1f}us",
        )

        # 7. Hostile Wasm infinite loop -> hardware watchdog timeout
        rc, d = run_cmd(["wasm", loop_p, "--timeout-ms", "60", "--json"])
        check(
            "wasm:hostile_infloop_timeout",
            rc != 0 and (not d["ok"]) and d["status"] == "timeout",
            f"status={d['status']} run={d['run_ns']/1e6:.1f}ms",
        )

        # 8. Hostile Wasm linear memory OOB -> clean abort
        rc, d = run_cmd(["wasm", oob_p, "--json"])
        check(
            "wasm:hostile_linear_mem_oob",
            rc != 0 and (not d["ok"]) and "guest_abort" in d["status"] and "mem OOB" in d["status"],
            f"status={d['status']}",
        )

    passed = sum(1 for _, ok, _ in results if ok)
    total = len(results)
    print(f"\nSummary: {passed}/{total} Phase 3 Lua/Wasm hardware microVM probes passed")
    sys.exit(0 if passed == total else 1)


if __name__ == "__main__":
    main()
