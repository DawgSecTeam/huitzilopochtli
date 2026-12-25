"""H-02 integration: mTLS origin authentication over a real engine.

With HUITZILOPOCHTLI_TLS_CLIENT_CA set, the engine requires every client to
present a certificate signed by that CA — so an edge proxy (Cloudflare
Access / mTLS) can be the only path to the origin port and direct LAN access
no longer bypasses the edge controls. Verifies: no-cert clients are rejected
at the handshake, CA-signed clients reach /health, and certificates signed by
a different CA are rejected.
"""
import os
import shutil
import socket
import ssl
import subprocess
import sys
import time

import pytest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _openssl(*args):
    subprocess.run(["openssl", *args], check=True, capture_output=True)


def _make_certs(tmp_path):
    ca_key, ca_cert = tmp_path / "ca.key", tmp_path / "ca.pem"
    srv_key, srv_cert = tmp_path / "srv.key", tmp_path / "srv.pem"
    cli_key, cli_csr, cli_cert = (tmp_path / "client.key", tmp_path / "client.csr",
                                  tmp_path / "client.pem")
    _openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(ca_key),
             "-out", str(ca_cert), "-days", "1", "-subj", "/CN=test-ca")
    _openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(srv_key),
             "-out", str(srv_cert), "-days", "1", "-subj", "/CN=localhost")
    _openssl("req", "-newkey", "rsa:2048", "-nodes", "-keyout", str(cli_key),
             "-out", str(cli_csr), "-subj", "/CN=edge-proxy")
    _openssl("x509", "-req", "-in", str(cli_csr), "-CA", str(ca_cert),
             "-CAkey", str(ca_key), "-CAcreateserial", "-out", str(cli_cert),
             "-days", "1")
    return ca_cert, srv_cert, srv_key, cli_cert, cli_key


def _spawn_engine(tmp_path, port, ca_cert, srv_cert, srv_key):
    env = dict(os.environ)
    env.update({
        "HUITZILOPOCHTLI_DB_PATH": str(tmp_path / "engine.db"),
        "HUITZILOPOCHTLI_PORT": str(port),
        "HUITZILOPOCHTLI_PUBLIC_URL": f"https://127.0.0.1:{port}",
        "HUITZILOPOCHTLI_BIND": "127.0.0.1",
        "HUITZILOPOCHTLI_ADMIN_TOKEN": "mtls-test-token",
        "HUITZILOPOCHTLI_TLS_CERT": str(srv_cert),
        "HUITZILOPOCHTLI_TLS_KEY": str(srv_key),
        "HUITZILOPOCHTLI_TLS_CLIENT_CA": str(ca_cert),
        "HUITZILOPOCHTLI_BOXES_DIR": str(tmp_path / "boxes"),
        "PYTHONUNBUFFERED": "1",
    })
    (tmp_path / "boxes").mkdir(exist_ok=True)
    return subprocess.Popen([sys.executable, "-m", "engine.server"],
                            cwd=REPO_ROOT, env=env,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True)


def _handshake(port, ctx):
    """Return the response bytes, or None when the TLS handshake is rejected."""
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=3) as raw:
            with ctx.wrap_socket(raw, server_hostname="localhost") as tls:
                tls.sendall(b"GET /health HTTP/1.0\r\nHost: localhost\r\n\r\n")
                data = b""
                while True:
                    chunk = tls.recv(4096)
                    if not chunk:
                        break
                    data += chunk
        return data
    except (ssl.SSLError, OSError):
        return None


def _client_context(srv_cert, cert=None, key=None):
    ctx = ssl.create_default_context(cafile=str(srv_cert))
    ctx.check_hostname = False
    if cert is not None:
        ctx.load_cert_chain(str(cert), str(key))
    else:
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


@pytest.fixture
def mtls_engine(tmp_path):
    if shutil.which("openssl") is None:
        pytest.skip("openssl binary not available")
    ca_cert, srv_cert, srv_key, cli_cert, cli_key = _make_certs(tmp_path)
    port = _free_port()
    proc = _spawn_engine(tmp_path, port, ca_cert, srv_cert, srv_key)
    try:
        yield port, srv_cert, cli_cert, cli_key, tmp_path
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()


def test_mtls_rejects_clients_without_a_certificate(mtls_engine):
    port, srv_cert, _cli_cert, _cli_key, _tmp = mtls_engine
    ctx = _client_context(srv_cert)
    for _ in range(50):
        if _handshake(port, ctx) is None:
            return
        time.sleep(0.1)
    raise AssertionError("handshake without a client certificate was accepted")


def test_mtls_accepts_a_ca_signed_client_certificate(mtls_engine):
    port, srv_cert, cli_cert, cli_key, _tmp = mtls_engine
    ctx = _client_context(srv_cert, cli_cert, cli_key)
    for _ in range(50):
        data = _handshake(port, ctx)
        if data is not None:
            assert b"200" in data.split(b"\r\n", 1)[0]
            assert b'"ok": true' in data
            return
        time.sleep(0.1)
    raise AssertionError("engine did not come up for a CA-signed client")


def test_mtls_rejects_a_certificate_signed_by_a_different_ca(mtls_engine):
    port, srv_cert, _cli_cert, _cli_key, tmp_path = mtls_engine
    evil_key, evil_cert = tmp_path / "evil.key", tmp_path / "evil.pem"
    _openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes",
             "-keyout", str(evil_key), "-out", str(evil_cert),
             "-days", "1", "-subj", "/CN=evil")
    ctx = _client_context(srv_cert, evil_cert, evil_key)
    for _ in range(50):
        if _handshake(port, ctx) is None:
            return
        time.sleep(0.1)
    raise AssertionError("handshake with a wrong-CA certificate was accepted")
