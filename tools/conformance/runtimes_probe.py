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


def build_wasi_hello_and_stderr():
    """Standard WASI Preview 1 module: fd_write(stdout), fd_write(stderr), proc_exit(0)."""
    out_msg = b"wasi-stdout-ok\n"
    err_msg = b"wasi-stderr-log"
    # Memory layout:
    # 0x00: out iovec {ptr=64, len=len(out_msg)}
    # 0x08: err iovec {ptr=128, len=len(err_msg)}
    # 0x10: nwritten (u32)
    # 0x40: out_msg
    # 0x80: err_msg
    # Type 0: (i32,i32,i32,i32)->i32  (fd_write)
    # Type 1: (i32)->()               (proc_exit)
    # Type 2: ()->()                  (_start)
    sec_type = section(1, b"\x03"
        b"\x60\x04\x7f\x7f\x7f\x7f\x01\x7f"
        b"\x60\x01\x7f\x00"
        b"\x60\x00\x00")
    mod_wasi = b"\x16wasi_snapshot_preview1"
    sec_imp = section(2, b"\x02"
        + mod_wasi + b"\x08fd_write\x00\x00"
        + mod_wasi + b"\x09proc_exit\x00\x01")
    sec_func = section(3, b"\x01\x02")
    sec_mem = section(5, b"\x01\x00\x01")
    sec_exp = section(7, b"\x02\x06memory\x02\x00\x06_start\x00\x02")
    body = bytearray(b"\x00")
    # fd_write(1, 0, 1, 16) -> drop
    body += b"\x41\x01\x41\x00\x41\x01\x41\x10\x10\x00\x1a"
    # fd_write(2, 8, 1, 16) -> drop
    body += b"\x41\x02\x41\x08\x41\x01\x41\x10\x10\x00\x1a"
    # proc_exit(0)
    body += b"\x41\x00\x10\x01"
    body += b"\x0b"
    sec_code = section(10, b"\x01" + leb_u32(len(body)) + bytes(body))
    iovs = (
        (64).to_bytes(4, "little") + len(out_msg).to_bytes(4, "little")
        + (128).to_bytes(4, "little") + len(err_msg).to_bytes(4, "little")
    )
    data = (
        b"\x03"
        + b"\x00\x41\x00\x0b" + leb_u32(len(iovs)) + iovs
        + b"\x00\x41\xc0\x00\x0b" + leb_u32(len(out_msg)) + out_msg
        + b"\x00\x41\x80\x01\x0b" + leb_u32(len(err_msg)) + err_msg
    )
    sec_data = section(11, data)
    return b"\x00asm\x01\x00\x00\x00" + sec_type + sec_imp + sec_func + sec_mem + sec_exp + sec_code + sec_data


def build_wasi_env_clock_rand():
    """Standard WASI Preview 1 module exercising clock_time_get, random_get, environ_sizes_get, environ_get, args_sizes_get, args_get, fd_write."""
    # Type 0: (i32,i32,i32,i32)->i32  fd_write
    # Type 1: (i32,i64,i32)->i32      clock_time_get
    # Type 2: (i32,i32)->i32          random_get / environ_* / args_*
    # Type 3: ()->()                  _start
    sec_type = section(1, b"\x04"
        b"\x60\x04\x7f\x7f\x7f\x7f\x01\x7f"
        b"\x60\x03\x7f\x7e\x7f\x01\x7f"
        b"\x60\x02\x7f\x7f\x01\x7f"
        b"\x60\x00\x00")
    mod_wasi = b"\x16wasi_snapshot_preview1"
    # Imports: 0=fd_write, 1=clock_time_get, 2=random_get, 3=environ_sizes_get, 4=environ_get, 5=args_sizes_get, 6=args_get
    sec_imp = section(2, b"\x07"
        + mod_wasi + b"\x08fd_write\x00\x00"
        + mod_wasi + b"\x0eclock_time_get\x00\x01"
        + mod_wasi + b"\x0arandom_get\x00\x02"
        + mod_wasi + b"\x11environ_sizes_get\x00\x02"
        + mod_wasi + b"\x0benviron_get\x00\x02"
        + mod_wasi + b"\x0eargs_sizes_get\x00\x02"
        + mod_wasi + b"\x08args_get\x00\x02")
    sec_func = section(3, b"\x01\x03")
    sec_mem = section(5, b"\x01\x00\x01")
    sec_exp = section(7, b"\x02\x06memory\x02\x00\x06_start\x00\x07")
    # Memory map:
    # 0x000: clock_ns (u64)
    # 0x010: random 8 bytes
    # 0x020: env_cnt (u32), 0x024: env_buf_sz (u32)
    # 0x028: arg_cnt (u32), 0x02c: arg_buf_sz (u32)
    # 0x040: iov {ptr, len}, 0x048: nwritten
    # 0x100: env ptrs, 0x200: env buf
    # 0x400: arg ptrs, 0x500: arg buf
    def i32c(n):
        # signed LEB128 for non-negative small ints
        out = bytearray()
        while True:
            b = n & 0x7F
            n >>= 7
            if (n == 0 and (b & 0x40) == 0):
                out.append(b)
                break
            out.append(b | 0x80)
        return b"\x41" + bytes(out)

    body = bytearray(b"\x00")
    # clock_time_get(0, 0, 0) -> drop
    body += i32c(0) + b"\x42\x00" + i32c(0) + b"\x10\x01\x1a"
    # Verify clock_ns > 0: if (load_u64(0) == 0) unreachable
    body += i32c(0) + b"\x29\x03\x00\x50\x04\x40\x00\x0b"
    # random_get(16, 8) -> drop
    body += i32c(16) + i32c(8) + b"\x10\x02\x1a"
    # environ_sizes_get(32, 36) -> drop; environ_get(256, 512) -> drop
    body += i32c(32) + i32c(36) + b"\x10\x03\x1a"
    body += i32c(256) + i32c(512) + b"\x10\x04\x1a"
    # args_sizes_get(40, 44) -> drop; args_get(1024, 1280) -> drop
    body += i32c(40) + i32c(44) + b"\x10\x05\x1a"
    body += i32c(1024) + i32c(1280) + b"\x10\x06\x1a"
    # Build iov at 0x40: ptr=512 (env buf), len=mem[36] (env_buf_sz)
    body += i32c(64) + i32c(512) + b"\x36\x02\x00"
    body += i32c(68) + i32c(36) + b"\x28\x02\x00" + b"\x36\x02\x00"
    # fd_write(1, 64, 1, 72) -> drop
    body += i32c(1) + i32c(64) + i32c(1) + i32c(72) + b"\x10\x00\x1a"
    # Also write argv[0] ("worker", 6 bytes) from 1280
    body += i32c(64) + i32c(1280) + b"\x36\x02\x00"
    body += i32c(68) + i32c(6) + b"\x36\x02\x00"
    body += i32c(1) + i32c(64) + i32c(1) + i32c(72) + b"\x10\x00\x1a"
    body += b"\x0b"
    sec_code = section(10, b"\x01" + leb_u32(len(body)) + bytes(body))
    return b"\x00asm\x01\x00\x00\x00" + sec_type + sec_imp + sec_func + sec_mem + sec_exp + sec_code


def build_wasi_exit_code(exit_code):
    """Standard WASI Preview 1 module calling proc_exit(exit_code)."""
    sec_type = section(1, b"\x02\x60\x01\x7f\x00\x60\x00\x00")
    mod_wasi = b"\x16wasi_snapshot_preview1"
    sec_imp = section(2, b"\x01" + mod_wasi + b"\x09proc_exit\x00\x00")
    sec_func = section(3, b"\x01\x01")
    sec_exp = section(7, b"\x01\x06_start\x00\x01")
    body = b"\x00\x41" + leb_u32(exit_code) + b"\x10\x00\x0b"
    sec_code = section(10, b"\x01" + leb_u32(len(body)) + body)
    return b"\x00asm\x01\x00\x00\x00" + sec_type + sec_imp + sec_func + sec_exp + sec_code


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

    # 3. Hostile Lua infinite loop -> deterministic step-gas abort or hardware watchdog timeout
    rc, d = run_cmd(["lua", "-e", "while true do end", "--timeout-ms", "60", "--json"])
    check(
        "lua:hostile_infloop_timeout",
        rc != 0 and (not d["ok"]) and (d["status"] == "timeout" or "step limit exceeded" in d["status"]),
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

        # 9. Expanded Lua stdlib: tables, string.*, table.*, math.*, break, json.encode/decode
        lua_stdlib = """
local src = '{"user":"  matt  ","tags":["edge","wasm"],"n":-7}'
local obj = json.decode(src)
obj.user = string.upper(string.trim(obj.user))
table.insert(obj.tags, "wasi")
local parts = string.split("a,b,c", ",")
local joined = table.concat(parts, "-")
local sum = 0
for i = 1, 10 do
    if i == 5 then break end
    sum = sum + i
end
local out = {
    user = obj.user,
    tag_count = #obj.tags,
    third = obj.tags[3],
    sub = string.sub("bloodmist", 1, 5),
    found = string.find("bloodmist", "mist"),
    joined = joined,
    abs_n = math.abs(obj.n),
    clamped = math.clamp(99, 0, 42),
    sum = sum,
    rep = string.rep("x", 3),
    rev = string.reverse("abc"),
    sw = string.startswith("bloodmist", "blood"),
    ew = string.endswith("bloodmist", "mist"),
    rpl = string.replace("foo-bar-foo", "foo", "baz"),
    ty = type(obj),
}
write(json.encode(out))
"""
        rc, d = run_cmd(["lua", "-e", lua_stdlib, "--json"])
        parsed_lua = json.loads(d["output"]) if rc == 0 and d["ok"] else {}
        check(
            "lua:stdlib_tables_string_math_json",
            rc == 0 and d["ok"]
            and parsed_lua.get("user") == "MATT"
            and parsed_lua.get("tag_count") == 3
            and parsed_lua.get("third") == "wasi"
            and parsed_lua.get("sub") == "blood"
            and parsed_lua.get("found") == 6
            and parsed_lua.get("joined") == "a-b-c"
            and parsed_lua.get("abs_n") == 7
            and parsed_lua.get("clamped") == 42
            and parsed_lua.get("sum") == 10
            and parsed_lua.get("rep") == "xxx"
            and parsed_lua.get("rev") == "cba"
            and parsed_lua.get("sw") is True
            and parsed_lua.get("ew") is True
            and parsed_lua.get("rpl") == "baz-bar-baz"
            and parsed_lua.get("ty") == "table",
            f"out={parsed_lua}",
        )

        # 10. Lua random_hex under --allow-random vs default-deny
        rc_ok, d_ok = run_cmd(["lua", "-e", "write(random_hex(8))", "--allow-random", "--json"])
        rc_no, d_no = run_cmd(["lua", "-e", "write(random_hex(8))", "--json"])
        check(
            "lua:random_hex_allow_and_default_deny",
            rc_ok == 0 and d_ok["ok"] and len(d_ok["output"]) == 16
            and rc_no != 0 and "unauthorized_host_call" in d_no["status"],
            f"hex={d_ok.get('output')!r} deny={d_no.get('status')}",
        )

        # 11. WASI Preview 1: fd_write (stdout + stderr) + proc_exit(0)
        wasi_hi = os.path.join(td, "wasi_hi.wasm")
        open(wasi_hi, "wb").write(build_wasi_hello_and_stderr())
        rc, d = run_cmd(["wasm", wasi_hi, "--json"])
        check(
            "wasi:fd_write_stdout_stderr_and_proc_exit",
            rc == 0 and d["ok"] and d["output"] == "wasi-stdout-ok\n" and d["logs"] == "wasi-stderr-log",
            f"out={d['output']!r} logs={d['logs']!r}",
        )

        # 12. WASI Preview 1: clock_time_get + random_get + environ + args (+ default-deny check)
        wasi_env = os.path.join(td, "wasi_env.wasm")
        open(wasi_env, "wb").write(build_wasi_env_clock_rand())
        rc_ok, d_ok = run_cmd(["wasm", wasi_env, "--allow-clock", "--allow-random", "--json"])
        rc_no, d_no = run_cmd(["wasm", wasi_env, "--json"])
        check(
            "wasi:clock_random_environ_args",
            rc_ok == 0 and d_ok["ok"]
            and "PETARD_WASI=1" in d_ok["output"]
            and "REQUEST_METHOD=GET" in d_ok["output"]
            and "worker" in d_ok["output"]
            and rc_no != 0 and "unauthorized_host_call" in d_no["status"],
            f"out={d_ok.get('output')!r} deny={d_no.get('status')}",
        )

        # 13. WASI Preview 1: non-zero proc_exit(42)
        wasi_42 = os.path.join(td, "wasi_42.wasm")
        open(wasi_42, "wb").write(build_wasi_exit_code(42))
        rc, d = run_cmd(["wasm", wasi_42, "--json"])
        check(
            "wasi:proc_exit_nonzero_42",
            rc != 0 and (not d["ok"]) and d["status"] == "ok(code=42)",
            f"status={d['status']}",
        )

        # 14. Dirty-page incremental snapshot restore verification via `petard bench`
        bproc = subprocess.run(
            [PETARD, "bench", "target/guests/sha256.bin", "--cold-iters", "2", "--iters", "50"],
            cwd=ROOT, capture_output=True, text=True, timeout=10.0,
        )
        dirty_line = ""
        for ln in bproc.stdout.splitlines():
            if "dirty_pages:" in ln:
                dirty_line = ln.strip()
        dirty_ok = False
        if bproc.returncode == 0 and dirty_line:
            # Example: dirty_pages: last=2/80 incremental=55/55 saved=68640KB
            parts = dict(tok.split("=", 1) for tok in dirty_line.replace("dirty_pages:", "").split() if "=" in tok)
            last_n, tot_n = (int(x) for x in parts.get("last", "999/1").split("/"))
            inc_n, all_n = (int(x) for x in parts.get("incremental", "0/1").split("/"))
            dirty_ok = (1 <= last_n <= 16) and (last_n < tot_n) and (inc_n == all_n) and (inc_n >= 50)
        check(
            "dirty:incremental_snapshot_restore",
            dirty_ok,
            dirty_line or bproc.stdout.strip(),
        )

    passed = sum(1 for _, ok, _ in results if ok)
    total = len(results)
    print(f"\nSummary: {passed}/{total} Phase 3 Lua/Wasm hardware microVM probes passed")
    sys.exit(0 if passed == total else 1)


if __name__ == "__main__":
    main()
