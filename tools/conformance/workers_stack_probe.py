#!/usr/bin/env python3
"""End-to-end Blood Edge Workers stack probe:
   - Multi-app TOML manifest (Lua counter, Lua greeter, Native SHA-256, Blood-to-Wasm worker)
   - Live bloodkey RESP2 KV backend (or fallback MiniRespServer on CI) with namespace isolation
   - Live 3-tier bloodbal -> petard -> bloodkey proxy chain (when bloodbal binary present)
   - Unix domain socket transport (--unix) + petard top --unix --once
   - Multi-process 4-worker hardware microVM pool (--workers 4) under 8-thread concurrent load
"""

import concurrent.futures
import hashlib
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
PETARD = os.path.join(ROOT, "target", "petard")
MANIFEST = os.path.join(ROOT, "examples", "workers", "workers.toml")
GUESTS = os.path.join(ROOT, "target", "guests")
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


def unix_http(sock_path, method, path, body=b""):
    req = (
        f"{method} {path} HTTP/1.1\r\n"
        f"Host: localhost\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"Connection: close\r\n\r\n"
    ).encode() + body
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(3.0)
        s.connect(sock_path)
        s.sendall(req)
        chunks = []
        while True:
            d = s.recv(4096)
            if not d:
                break
            chunks.append(d)
    raw = b"".join(chunks)
    sep = raw.find(b"\r\n\r\n")
    return raw[:sep].decode(errors="replace"), raw[sep + 4:]


class MiniRespServer:
    """Fallback RESP2 server for CI when bloodkey binary is not alongside petard."""
    def __init__(self, port):
        self.port = port
        self.store = {}
        self.lock = threading.Lock()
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
                    with self.lock:
                        v = self.store.get(args[1])
                    if v is None:
                        conn.sendall(b"$-1\r\n")
                    else:
                        conn.sendall(f"${len(v)}\r\n".encode() + v + b"\r\n")
                elif cmd == b"SET" and len(args) >= 3:
                    with self.lock:
                        self.store[args[1]] = args[2]
                    conn.sendall(b"+OK\r\n")
                else:
                    conn.sendall(b"-ERR unknown\r\n")

    def close(self):
        self.stop_ev.set()
        self.sock.close()


def kill_proc_group(proc):
    if proc is None:
        return
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
    except Exception:
        try:
            proc.terminate()
        except Exception:
            pass
    try:
        proc.wait(timeout=3.0)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except Exception:
            proc.kill()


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
            start_new_session=True,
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
        start_new_session=True,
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
            and health.get("apps") == 4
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

        # 4. Hit REAL compiled Blood-to-Wasm worker on /blood (twice -> visits=1, visits=2 in bloodkey!)
        req_b1 = urllib.request.Request(
            f"http://127.0.0.1:{daemon_port}/blood?edge=1",
            data=b"inception",
            method="POST",
        )
        with urllib.request.urlopen(req_b1, timeout=3.0) as r:
            b1_out = r.read().decode().strip()
            b1_app = r.headers.get("X-Petard-App")
        with urllib.request.urlopen(f"http://127.0.0.1:{daemon_port}/blood", timeout=3.0) as r:
            b2_out = r.read().decode().strip()
        raw_bkv = resp_cmd(bk_port, "GET", "petard:blood:visits")
        check(
            "workers:blood_to_wasm_worker_with_bloodkey",
            b1_app == "blood"
            and b1_out == "worker=blood_wasm method=POST path=/blood?edge=1 visits=1 body=inception"
            and b2_out == "worker=blood_wasm method=GET path=/blood visits=2"
            and raw_bkv == b"$1\r\n2\r\n",
            f"b1={b1_out!r} b2={b2_out!r}",
        )

        # 5. Hit native /sha256 worker -> seamless hot VM swap + exact SHA-256!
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

        # 6. Direct named-app JSON endpoint: POST /v1/apps/counter/run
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
            f"app={named_res.get('app')} out={named_res.get('output','').strip()!r}",
        )

        # 7. GET /v1/apps registry check
        with urllib.request.urlopen(f"http://127.0.0.1:{daemon_port}/v1/apps", timeout=1.0) as r:
            apps_res = json.loads(r.read().decode())
        apps_by_name = {a["name"]: a for a in apps_res.get("apps", [])}
        check(
            "workers:apps_registry_stats",
            len(apps_by_name) == 4
            and apps_by_name["counter"]["runs"] == 4
            and apps_by_name["greeter"]["runs"] == 1
            and apps_by_name["blood"]["runs"] == 2
            and apps_by_name["sha256"]["runs"] == 1,
            f"apps={list(apps_by_name.keys())}",
        )

        # 8. Optional full 3-tier live test through real bloodbal reverse proxy!
        if os.path.isfile(BLOODBAL_BIN) and os.access(BLOODBAL_BIN, os.X_OK):
            bal_port = free_port()
            bal_proc = subprocess.Popen(
                [BLOODBAL_BIN, "--listen", f"127.0.0.1:{bal_port}", "--upstream", f"127.0.0.1:{daemon_port}"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            try:
                bal_out = None
                for _ in range(40):
                    try:
                        with urllib.request.urlopen(f"http://127.0.0.1:{bal_port}/blood", timeout=2.0) as r:
                            bal_out = r.read().decode().strip()
                            break
                    except Exception:
                        time.sleep(0.05)
                check(
                    "workers:3tier_bloodbal_petard_wasm_bloodkey",
                    bal_out == "worker=blood_wasm method=GET path=/blood visits=3",
                    f"bloodbal->petard(blood.wasm)->bloodkey out={bal_out!r}",
                )
            finally:
                kill_proc_group(bal_proc)
    finally:
        kill_proc_group(daemon_proc)

    # 9. Unix Domain Socket Transport (--unix) + petard top --unix --once
    with tempfile.TemporaryDirectory() as td:
        sock_path = os.path.join(td, "petard.sock")
        unix_proc = subprocess.Popen(
            [PETARD, "daemon", "--image", os.path.join(GUESTS, "sha256.bin"), "--unix", sock_path],
            cwd=ROOT,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
        try:
            ready = False
            for _ in range(40):
                if os.path.exists(sock_path):
                    try:
                        hdr, body = unix_http(sock_path, "GET", "/health")
                        if "200 OK" in hdr and json.loads(body.decode()).get("ok"):
                            ready = True
                            break
                    except Exception:
                        pass
                time.sleep(0.05)

            hdr, body = unix_http(sock_path, "POST", "/v1/run?raw=1", b"unix-socket-petard")
            expected = hashlib.sha256(b"unix-socket-petard").hexdigest() + "\n"
            tui_proc = subprocess.run(
                [PETARD, "top", "--unix", sock_path, "--once"],
                cwd=ROOT,
                capture_output=True,
                text=True,
                timeout=3.0,
            )
            check(
                "workers:unix_socket_and_tui",
                ready
                and "200 OK" in hdr
                and body.decode() == expected
                and tui_proc.returncode == 0
                and "ONLINE" in tui_proc.stdout
                and "Total=1" in tui_proc.stdout,
                f"unix={sock_path} sha256={body.decode().strip()[:16]}...",
            )
        finally:
            kill_proc_group(unix_proc)

    # 10. Multi-Process 4-Worker Hardware MicroVM Pool (--workers 4) under 8-thread concurrent load!
    pool_port = free_port()
    pool_proc = subprocess.Popen(
        [
            PETARD, "daemon",
            "--config", MANIFEST,
            "--port", str(pool_port),
            "--workers", "4",
            "--kv-backend", f"bloodkey://127.0.0.1:{bk_port}",
        ],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    try:
        pool_health = None
        for _ in range(80):
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{pool_port}/health", timeout=1.0) as r:
                    pool_health = json.loads(r.read().decode())
                    break
            except Exception:
                time.sleep(0.05)

        def call_one(i):
            if i % 3 == 0:
                payload = f"pool-msg-{i}".encode()
                req = urllib.request.Request(f"http://127.0.0.1:{pool_port}/sha256", data=payload, method="POST")
                with urllib.request.urlopen(req, timeout=5.0) as r:
                    return r.read().decode().strip() == hashlib.sha256(payload).hexdigest()
            elif i % 3 == 1:
                req = urllib.request.Request(f"http://127.0.0.1:{pool_port}/greet", data=f"u{i}".encode(), method="POST")
                with urllib.request.urlopen(req, timeout=5.0) as r:
                    return f"hello=u{i}" in r.read().decode()
            else:
                with urllib.request.urlopen(f"http://127.0.0.1:{pool_port}/blood?n={i}", timeout=5.0) as r:
                    return f"worker=blood_wasm method=GET path=/blood?n={i}" in r.read().decode()

        t0 = time.monotonic()
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
            futs = [ex.submit(call_one, i) for i in range(48)]
            ok_cnt = sum(1 for f in futs if f.result())
        elapsed_ms = (time.monotonic() - t0) * 1000.0

        # Sample /health 16 times concurrently to observe multiple distinct worker_ids
        seen_workers = set()
        def probe_wid(_):
            with urllib.request.urlopen(f"http://127.0.0.1:{pool_port}/health", timeout=2.0) as r:
                return json.loads(r.read().decode()).get("worker_id")
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
            for wid in ex.map(probe_wid, range(24)):
                seen_workers.add(wid)

        check(
            "workers:4worker_multiprocess_pool_concurrent",
            pool_health is not None
            and pool_health.get("pool_workers") == 4
            and ok_cnt == 48
            and len(seen_workers) >= 2,
            f"48/48 mixed (sha256+lua+blood.wasm) across 4 HV workers in {elapsed_ms:.1f}ms, workers_seen={sorted(seen_workers)}",
        )
    finally:
        kill_proc_group(pool_proc)
        kill_proc_group(bk_proc)
        if mock_bk is not None:
            mock_bk.close()

    # 13. Remote HTTP --r2-backend & --sql-backend parity in standalone `petard daemon`
    import http.server
    r2_objs = {}
    sql_seen = []

    class MockStorageHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_PUT(self):
            ln = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(ln) if ln > 0 else b""
            r2_objs[self.path] = body
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_GET(self):
            if self.path in r2_objs:
                b = r2_objs[self.path]
                self.send_response(200)
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)
            else:
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()

        def do_DELETE(self):
            r2_objs.pop(self.path, None)
            self.send_response(204)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_POST(self):
            ln = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(ln) if ln > 0 else b""
            sql_seen.append((self.path, body.decode("utf-8", errors="replace")))
            out = b'{"ok":true,"columns":["v"],"rows":[{"v":7}]}\n'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

    st_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), MockStorageHandler)
    st_port = st_srv.server_address[1]
    st_thr = threading.Thread(target=st_srv.serve_forever, daemon=True)
    st_thr.start()

    rem_port = free_port()
    rem_proc = None
    try:
        with tempfile.TemporaryDirectory(prefix="petard_rem_") as rtd:
            lua_p = os.path.join(rtd, "storage.lua")
            with open(lua_p, "w") as f:
                f.write(
                    'r2_put("edge", "hello.txt", req_body())\n'
                    'local v = r2_get("edge", "hello.txt") or ""\n'
                    'local q = sql_query("appdb", "SELECT 7 AS v") or ""\n'
                    'write(json.encode({ r2 = v, sql = json.decode(q) }))\n'
                )
            cfg_p = os.path.join(rtd, "workers.toml")
            with open(cfg_p, "w") as f:
                f.write(
                    f'bind = "127.0.0.1"\nport = {rem_port}\nworkers = 1\n'
                    f'lua_guest = "{os.path.join(ROOT, "target", "guests", "lua_guest.bin")}"\n'
                    f'[[app]]\nname = "st"\nkind = "lua"\nroute = "/st"\nsrc = "{lua_p}"\n'
                    f'allow_r2 = true\nallow_sql = true\n'
                )
            rem_proc = subprocess.Popen(
                [
                    PETARD, "daemon", "--config", cfg_p,
                    "--r2-backend", f"http://127.0.0.1:{st_port}",
                    "--sql-backend", f"http://127.0.0.1:{st_port}",
                ],
                cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            for _ in range(60):
                try:
                    with urllib.request.urlopen(f"http://127.0.0.1:{rem_port}/health", timeout=1.0) as r:
                        if r.status == 200:
                            break
                except Exception:
                    time.sleep(0.05)
            req_st = urllib.request.Request(f"http://127.0.0.1:{rem_port}/st", data=b"dist-r2-ok", method="POST")
            with urllib.request.urlopen(req_st, timeout=3.0) as r:
                st_j = json.loads(r.read().decode())
            check(
                "workers:remote_r2_and_sql_backends",
                st_j.get("r2") == "dist-r2-ok"
                and st_j.get("sql", {}).get("ok") is True
                and r2_objs.get("/edge/hello.txt") == b"dist-r2-ok"
                and any("/v1/databases/appdb/query" in p for p, _ in sql_seen),
                f"reply={st_j}",
            )
    finally:
        if rem_proc is not None:
            kill_proc_group(rem_proc)
        st_srv.shutdown()
        st_srv.server_close()

    passed = sum(1 for _, ok, _ in results if ok)
    total = len(results)
    print(f"\nSummary: {passed}/{total} Blood Edge Workers stack probes passed")
    sys.exit(0 if passed == total else 1)


if __name__ == "__main__":
    main()
