#!/usr/bin/env python3
"""Live TLS verification, HTTP status code, and TLS 1.3 fallback tests for linux/native_apple_api.cpp."""
import http.server
import os
import shutil
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
from pathlib import Path


def make_self_signed_cert(tmpdir: Path):
    key_path = tmpdir / "server.key"
    cert_path = tmpdir / "server.crt"
    cfg_path = tmpdir / "openssl.cnf"
    cfg_path.write_text(
        "[req]\n"
        "distinguished_name=dn\n"
        "x509_extensions=v3_req\n"
        "prompt=no\n"
        "[dn]\n"
        "CN=127.0.0.1\n"
        "[v3_req]\n"
        "subjectAltName=IP:127.0.0.1,DNS:localhost\n",
        encoding="utf-8",
    )
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(key_path),
            "-out", str(cert_path),
            "-days", "1",
            "-config", str(cfg_path),
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return cert_path, key_path


class MockHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        if self.path == "/status/403":
            code = 403
            payload = b"forbidden"
        elif self.path == "/status/500":
            code = 500
            payload = b"server-error"
        else:
            code = 200
            proto = self.connection.version() if hasattr(self.connection, "version") else "unknown"
            payload = f"ok:{proto}".encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, fmt, *args):
        return


class ThreadedTLSServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        # Expected when clients abort the TLS handshake on untrusted/mismatched certs.
        return


def start_tls_server(cert_path: Path, key_path: Path, min_ver, max_ver):
    srv = ThreadedTLSServer(("127.0.0.1", 0), MockHandler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = min_ver
    ctx.maximum_version = max_ver
    ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, port


def run_probe(probe_bin: str, url: str, env_overrides: dict, runtime_dir: str = ""):
    env = os.environ.copy()
    for k in ("NATIVE_LITE_CA_BUNDLE", "NATIVE_LITE_INSECURE_TLS", "NATIVE_LITE_TLS_MODE"):
        env.pop(k, None)
    env.update(env_overrides)
    cmd = [probe_bin, url]
    if runtime_dir:
        cmd += ["--runtime-dir", runtime_dir]
    res = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=15)
    return res.returncode, res.stdout.strip(), res.stderr.strip()


def main():
    if len(sys.argv) < 2:
        raise SystemExit(f"usage: {sys.argv[0]} <tls-curl-probe-bin> [bundled-cacert-pem]")
    probe_bin = sys.argv[1]
    bundled_ca = sys.argv[2] if len(sys.argv) > 2 else ""

    if not shutil.which("openssl"):
        raise SystemExit("openssl CLI is required for tls_curl_live_test.py")

    with tempfile.TemporaryDirectory(prefix="native-lite-tls-test-") as td:
        tmpdir = Path(td)
        cert_path, key_path = make_self_signed_cert(tmpdir)

        # Create a fake runtime dir containing the real Mozilla cacert.pem if given.
        rt_dir = ""
        if bundled_ca and Path(bundled_ca).is_file():
            rt = tmpdir / "runtime"
            (rt / "certs").mkdir(parents=True)
            shutil.copy2(bundled_ca, rt / "certs" / "cacert.pem")
            rt_dir = str(rt)

        # 1. TLS 1.3-only mock server with self-signed cert.
        srv13, port13 = start_tls_server(
            cert_path, key_path, ssl.TLSVersion.TLSv1_3, ssl.TLSVersion.TLSv1_3
        )
        # 2. TLS 1.2-only mock server with self-signed cert.
        srv12, port12 = start_tls_server(
            cert_path, key_path, ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_2
        )
        try:
            # Test A: Self-signed cert MUST be rejected by default (even with bundled Mozilla CA).
            rc, out, err = run_probe(probe_bin, f"https://127.0.0.1:{port13}/", {}, rt_dir)
            assert rc != 0 and "ok=0" in out, f"expected default TLS reject, got rc={rc} out={out} err={err}"
            print("[PASS] self-signed certificate rejected by default")

            # Test B: Explicit NATIVE_LITE_CA_BUNDLE trusts the test CA over TLS 1.3 and reads HTTP 200.
            rc, out, err = run_probe(
                probe_bin,
                f"https://127.0.0.1:{port13}/",
                {"NATIVE_LITE_CA_BUNDLE": str(cert_path), "NATIVE_LITE_TLS_MODE": "auto"},
                rt_dir,
            )
            assert rc == 0 and "status=200" in out and "body=ok:TLSv1.3" in out, (
                f"expected TLSv1.3 200, got rc={rc} out={out} err={err}"
            )
            print("[PASS] TLS 1.3-only server verified with CA bundle (status=200)")

            # Test C: Non-200 HTTP status codes are accurately returned (CURLINFO_RESPONSE_CODE = 0x200002).
            for code in (403, 500):
                rc, out, err = run_probe(
                    probe_bin,
                    f"https://127.0.0.1:{port13}/status/{code}",
                    {"NATIVE_LITE_CA_BUNDLE": str(cert_path)},
                    rt_dir,
                )
                assert rc == 0 and f"status={code}" in out, (
                    f"expected status={code}, got rc={rc} out={out} err={err}"
                )
            print("[PASS] non-200 HTTP status codes accurately returned (403, 500)")

            # Test D: TLS 1.2-only server FAILS when forced to 1.3 only.
            rc, out, err = run_probe(
                probe_bin,
                f"https://127.0.0.1:{port12}/",
                {"NATIVE_LITE_CA_BUNDLE": str(cert_path), "NATIVE_LITE_TLS_MODE": "1.3"},
                rt_dir,
            )
            assert rc != 0 and "ok=0" in out, (
                f"expected TLS 1.2-only server to fail under TLS_MODE=1.3, got rc={rc} out={out} err={err}"
            )
            print("[PASS] TLS 1.2-only server rejected when NATIVE_LITE_TLS_MODE=1.3")

            # Test E: TLS 1.2-only server AUTOMATICALLY SUCCEEDS via fallback in default auto mode.
            rc, out, err = run_probe(
                probe_bin,
                f"https://127.0.0.1:{port12}/",
                {"NATIVE_LITE_CA_BUNDLE": str(cert_path), "NATIVE_LITE_TLS_MODE": "auto"},
                rt_dir,
            )
            assert rc == 0 and "status=200" in out and "body=ok:TLSv1.2" in out, (
                f"expected TLS 1.2 auto-fallback 200, got rc={rc} out={out} err={err}"
            )
            print("[PASS] TLS 1.2-only server succeeded via automatic CURLE_SSL_CONNECT_ERROR fallback")

            # Test F: Explicit escape hatch NATIVE_LITE_INSECURE_TLS=1 bypasses verification.
            rc, out, err = run_probe(
                probe_bin,
                f"https://127.0.0.1:{port13}/",
                {"NATIVE_LITE_INSECURE_TLS": "1"},
                rt_dir,
            )
            assert rc == 0 and "status=200" in out, (
                f"expected insecure escape hatch 200, got rc={rc} out={out} err={err}"
            )
            print("[PASS] NATIVE_LITE_INSECURE_TLS=1 escape hatch works")
        finally:
            srv13.shutdown()
            srv12.shutdown()
            srv13.server_close()
            srv12.server_close()


if __name__ == "__main__":
    main()
