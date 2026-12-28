#!/usr/bin/env python3
"""Phase 2 end-to-end tests: Host KV, Secret-Injected Allowlisted HTTP Egress, Warm Daemon & TUI."""

import hashlib
import http.server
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
GUESTS = os.path.join(ROOT, "target", "guests")


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class EchoSecretHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        secret = self.headers.get("X-Api-Key", "<missing>")
        body = f"secret_seen={secret};path={self.path}".encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        pass


def main():
    results = []

    def check(name, cond, detail=""):
        status = "PASS" if cond else "FAIL"
        results.append((name, cond, detail))
        print(f"[{status}] {name}" + (f" -- {detail}" if detail else ""))

    # 1. Start mock upstream server for secret-injected HTTP egress
    mock_port = free_port()
    srv = http.server.HTTPServer(("127.0.0.1", mock_port), EchoSecretHandler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()

    try:
        img = os.path.join(GUESTS, "kv_http_demo.bin")
        # 1a. Allowed host + host-side secret injection
        cmd = [
            PETARD, "run", img, "--json",
            "--allow-kv",
            "--allow-http-host", f"127.0.0.1:{mock_port}",
            "--secret", "X-Api-Key=petard-secret-42",
            "--input", f"http://127.0.0.1:{mock_port}/v1/echo",
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=5.0)
        d = json.loads(proc.stdout.strip().splitlines()[-1])
        check(
            "egress:kv_and_secret_injected_http",
            proc.returncode == 0
            and d["ok"]
            and "kv=from-guest|http=200\nsecret_seen=petard-secret-42;path=/v1/echo" == d["output"],
            f"out={d['output']!r}",
        )

        # 1b. SSRF / AWS IMDS metadata IP blocked by host allowlist
        cmd_ssrf = [
            PETARD, "run", img, "--json",
            "--allow-kv",
            "--allow-http-host", f"127.0.0.1:{mock_port}",
            "--secret", "X-Api-Key=petard-secret-42",
            "--input", "http://169.254.169.254/latest/meta-data/",
        ]
        proc2 = subprocess.run(cmd_ssrf, capture_output=True, text=True, timeout=5.0)
        d2 = json.loads(proc2.stdout.strip().splitlines()[-1])
        check(
            "egress:ssrf_imds_blocked",
            proc2.returncode == 0 and d2["ok"] and "ERR host_denied:169.254.169.254" in d2["output"],
            f"out={d2['output']!r}",
        )

        # 2. Start live petard daemon with warm-snapshotted sha256 guest
        daemon_port = free_port()
        sha_img = os.path.join(GUESTS, "sha256.bin")
        daemon_proc = subprocess.Popen(
            [PETARD, "daemon", "--image", sha_img, "--port", str(daemon_port)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            # Wait for /health
            health = None
            for _ in range(40):
                try:
                    with urllib.request.urlopen(f"http://127.0.0.1:{daemon_port}/health", timeout=1.0) as r:
                        health = json.loads(r.read().decode())
                        break
                except Exception:
                    time.sleep(0.05)

            check(
                "daemon:health",
                health is not None and health.get("ok") is True and health.get("snap_kb", 0) > 0,
                f"health={health}",
            )

            # 100 warm-snapshot invocations over HTTP
            all_ok = True
            t0 = time.monotonic()
            for idx in range(100):
                payload = f"petard-req-{idx}".encode()
                expected = hashlib.sha256(payload).hexdigest() + "\n"
                req = urllib.request.Request(
                    f"http://127.0.0.1:{daemon_port}/v1/run",
                    data=payload,
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=2.0) as r:
                    rd = json.loads(r.read().decode())
                    if not (rd.get("ok") and rd.get("output") == expected):
                        all_ok = False
                        break
            elapsed_ms = (time.monotonic() - t0) * 1000.0
            check(
                "daemon:100_warm_http_runs",
                all_ok,
                f"100 warm microVM HTTP calls in {elapsed_ms:.1f}ms ({elapsed_ms/100:.2f}ms/req incl. HTTP)",
            )

            # Raw mode
            req_raw = urllib.request.Request(
                f"http://127.0.0.1:{daemon_port}/v1/run?raw=1",
                data=b"raw-test",
                method="POST",
            )
            with urllib.request.urlopen(req_raw, timeout=2.0) as r:
                raw_out = r.read().decode()
            check(
                "daemon:raw_mode",
                raw_out == hashlib.sha256(b"raw-test").hexdigest() + "\n",
                f"out={raw_out.strip()[:16]}...",
            )

            # Metrics endpoint
            with urllib.request.urlopen(f"http://127.0.0.1:{daemon_port}/v1/metrics", timeout=1.0) as r:
                metrics = json.loads(r.read().decode())
            check(
                "daemon:metrics",
                metrics.get("total_runs") == 101 and metrics.get("ok_runs") == 101,
                f"total={metrics.get('total_runs')} avg_us={metrics.get('avg_us')}us max_us={metrics.get('max_us')}us",
            )

            # TUI --once probe
            tui_proc = subprocess.run(
                [PETARD, "top", "--port", str(daemon_port), "--once"],
                capture_output=True,
                text=True,
                timeout=3.0,
            )
            check(
                "daemon:tui_once",
                tui_proc.returncode == 0
                and "ONLINE" in tui_proc.stdout
                and "Total=101" in tui_proc.stdout,
                f"lines={len(tui_proc.stdout.splitlines())}",
            )
        finally:
            daemon_proc.terminate()
            try:
                daemon_proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                daemon_proc.kill()
    finally:
        srv.shutdown()

    passed = sum(1 for _, ok, _ in results if ok)
    total = len(results)
    print(f"\nSummary: {passed}/{total} Phase 2 daemon/egress/TUI probes passed")
    sys.exit(0 if passed == total else 1)


if __name__ == "__main__":
    main()
