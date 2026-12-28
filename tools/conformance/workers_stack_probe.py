#!/usr/bin/env python3
"""End-to-end Blood Edge Workers stack probe:
   [bloodbal (when present)] -> petard multi-app Workers daemon -> live bloodkey (or RESP2 mock).
"""

import hashlib
import json
import os
import socket
import subprocess
import sys
import threading
import time
import urllib.request

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
PETARD = os.path.join(ROOT, "target", "petard")
MANIFEST = os.path.join(ROOT, "examples", "workers", "workers.toml")
BLOODKEY_BIN = os.path.abspath(os.path.join(ROOT, "..", "bloodkey", "target", "bloodkey"))
BLOODBAL_BIN = os.path.abspath(os.path.join(ROOT, "..", "bloodbal", "target", "bloodbal"))


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def resp_cmd(port, *args):
    payload = f"*{len(args)}\r\n".encode()
    for a in args:
        ab = a.encode() if isinstance(a, str) else a
        payload += f"${len(ab)}\r\n".encode() + ab + b"\r\n"
    with socket.create_connection(("127.0.0.1", port), timeout=2.0) as s:
        s.sendall(payload)
        return s.recv(4096)


class MiniRespServer:
    """Fallback RESP2 server for CI when bloodkey binary is not alongside petard."""
    def __init__(self, port):
        self.port = port
        self.store = {}
        self.stop_ev = threading.Event()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", port))
        self.sock.listen(64)
        self.sock.settimeout(0.2)
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while not self.stop_ev.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn):
        with conn:
            f = conn.makefile("rb")
            while True:
                line = f.readline()
                if not line or not line.startswith(b"*"):
                    break
                n = int(line[1:].strip())
                args = []
                for _ in range(n):
                    blen = int(f.readline()[1:].strip())
                    data = f.read(blen)
                    f.read(2)
                    args.append(data)
                cmd = args[0].upper()
                if cmd == b"PING":
                    conn.sendall(b"+PONG\r\n")
                elif cmd == b"GET" and len(args) >= 2:
                    v = self.store.get(args[1])
                    if v is None:
                        conn.sendall(b"$-1\r\n")
                    else:
                        conn.sendall(f"${len(v)}\r\n".encode() + v + b"\r\n")
                elif cmd == b"SET" and len(args) >= 3:
                    self.store[args[1]] = args[2]
                    conn.sendall(b"+OK\r\n")
                else:
                    conn.sendall(b"-ERR unknown\r\n")

    def close(self):
        self.stop_ev.set()
        self.sock.close()


def main():
    results = []

    def check(name, cond, detail=""):
        status = "PASS" if cond else "FAIL"
        results.append((name, cond, detail))
        print(f"[{status}] {name}" + (f" -- {detail}" if detail else ""))

    bk_port = free_port()
    bk_proc = None
    mock_bk = None
    bk_kind = "mock_resp2"

    if os.path.isfile(BLOODKEY_BIN) and os.access(BLOODKEY_BIN, os.X_OK):
        bk_proc = subprocess.Popen(
            [BLOODKEY_BIN, "--port", str(bk_port)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        bk_kind = "real_bloodkey"
        for _ in range(40):
            try:
                if b"PONG" in resp_cmd(bk_port, "PING"):
                    break
            except Exception:
                time.sleep(0.05)
    else:
        mock_bk = MiniRespServer(bk_port)

    daemon_port = free_port()
    daemon_proc = subprocess.Popen(
        [
            PETARD, "daemon",
            "--config", MANIFEST,
            "--port", str(daemon_port),
            "--kv-backend", f"bloodkey://127.0.0.1:{bk_port}",
        ],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    try:
        health = None
        for _ in range(40):
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{daemon_port}/health", timeout=1.0) as r:
                    health = json.loads(r.read().decode())
                    break
            except Exception:
                time.sleep(0.05)

        check(
            "workers:daemon_health_bloodkey",
            health is not None
            and health.get("ok") is True
            and health.get("apps") == 3
            and health.get("kv_backend") == "bloodkey",
            f"backend={bk_kind} health={health}",
        )

        # 1. Hit Lua counter worker 3 times on /hits -> persisted in live bloodkey!
        outs = []
        headers_ok = True
        for expected_n in (1, 2, 3):
            with urllib.request.urlopen(f"http://127.0.0.1:{daemon_port}/hits?req={expected_n}", timeout=2.0) as r:
                body = r.read().decode().strip()
                outs.append(body)
                if r.headers.get("X-Petard-App") != "counter":
                    headers_ok = False
        check(
            "workers:lua_counter_bloodkey_state",
            headers_ok
            and outs[0] == "worker=counter method=GET path=/hits?req=1 hits=1"
            and outs[1] == "worker=counter method=GET path=/hits?req=2 hits=2"
            and outs[2] == "worker=counter method=GET path=/hits?req=3 hits=3",
            f"last={outs[-1]!r}",
        )

        # 2. Verify exact namespaced key exists in live bloodkey
        raw_kv = resp_cmd(bk_port, "GET", "petard:counter:hits")
        check(
            "workers:bloodkey_namespaced_key_persisted",
            raw_kv == b"$1\r\n3\r\n",
            f"resp={raw_kv!r} ({bk_kind})",
        )

        # 3. Hit second Lua worker /greet -> ZERO VM swap & PROVES KV namespace isolation!
        req_g = urllib.request.Request(
            f"http://127.0.0.1:{daemon_port}/greet",
            data=b"matt",
            method="POST",
        )
        with urllib.request.urlopen(req_g, timeout=2.0) as r:
            greet_body = r.read().decode().strip()
            greet_app = r.headers.get("X-Petard-App")
        check(
            "workers:lua_greeter_kv_isolation",
            greet_app == "greeter"
            and greet_body == "worker=greeter hello=matt path=/greet kv_check=isolated",
            f"out={greet_body!r}",
        )

        # Verify ZERO VM swaps across counter & greeter (both share warm lua_guest.bin!)
        with urllib.request.urlopen(f"http://127.0.0.1:{daemon_port}/v1/metrics", timeout=1.0) as r:
            m1 = json.loads(r.read().decode())
        check(
            "workers:zero_vm_swap_across_lua_apps",
            m1.get("vm_swaps") == 0 and m1.get("total_runs") == 4,
            f"vm_swaps={m1.get('vm_swaps')} avg_us={m1.get('avg_us')}us",
        )

        # 4. Hit native /sha256 worker -> seamless hot VM swap + exact SHA-256!
        req_s = urllib.request.Request(
            f"http://127.0.0.1:{daemon_port}/sha256",
            data=b"blood-edge-workers",
            method="POST",
        )
        with urllib.request.urlopen(req_s, timeout=2.0) as r:
            sha_out = r.read().decode().strip()
            sha_app = r.headers.get("X-Petard-App")
        check(
            "workers:native_sha256_hot_swap",
            sha_app == "sha256" and sha_out == hashlib.sha256(b"blood-edge-workers").hexdigest(),
            f"sha256={sha_out[:16]}...",
        )

        # 5. Direct named-app JSON endpoint: POST /v1/apps/counter/run
        req_named = urllib.request.Request(
            f"http://127.0.0.1:{daemon_port}/v1/apps/counter/run",
            data=b"",
            method="POST",
        )
        with urllib.request.urlopen(req_named, timeout=2.0) as r:
            named_res = json.loads(r.read().decode())
        check(
            "workers:named_app_api",
            named_res.get("ok") is True
            and named_res.get("app") == "counter"
            and "hits=4" in named_res.get("output", ""),
            f"res={named_res}",
        )

        # 6. GET /v1/apps registry check
        with urllib.request.urlopen(f"http://127.0.0.1:{daemon_port}/v1/apps", timeout=1.0) as r:
            apps_res = json.loads(r.read().decode())
        apps_by_name = {a["name"]: a for a in apps_res.get("apps", [])}
        check(
            "workers:apps_registry_stats",
            len(apps_by_name) == 3
            and apps_by_name["counter"]["runs"] == 4
            and apps_by_name["greeter"]["runs"] == 1
            and apps_by_name["sha256"]["runs"] == 1,
            f"apps={list(apps_by_name.keys())}",
        )

        # 7. Optional full 3-tier live test through real bloodbal reverse proxy!
        if os.path.isfile(BLOODBAL_BIN) and os.access(BLOODBAL_BIN, os.X_OK):
            bal_port = free_port()
            bal_proc = subprocess.Popen(
                [BLOODBAL_BIN, "--listen", f"127.0.0.1:{bal_port}", "--upstream", f"127.0.0.1:{daemon_port}"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            try:
                bal_out = None
                for _ in range(40):
                    try:
                        with urllib.request.urlopen(f"http://127.0.0.1:{bal_port}/hits", timeout=1.0) as r:
                            bal_out = r.read().decode().strip()
                            break
                    except Exception:
                        time.sleep(0.05)
                check(
                    "workers:3tier_bloodbal_petard_bloodkey",
                    bal_out == "worker=counter method=GET path=/hits hits=5",
                    f"bloodbal->petard->bloodkey out={bal_out!r}",
                )
            finally:
                bal_proc.terminate()
                try:
                    bal_proc.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    bal_proc.kill()
    finally:
        daemon_proc.terminate()
        try:
            daemon_proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            daemon_proc.kill()
        if bk_proc is not None:
            bk_proc.terminate()
            try:
                bk_proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                bk_proc.kill()
        if mock_bk is not None:
            mock_bk.close()

    passed = sum(1 for _, ok, _ in results if ok)
    total = len(results)
    print(f"\nSummary: {passed}/{total} Blood Edge Workers stack probes passed")
    sys.exit(0 if passed == total else 1)


if __name__ == "__main__":
    main()
