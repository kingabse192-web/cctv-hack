import shutil
import socket
import ssl
import subprocess
import threading

import pytest

from absearch.models import PortInfo
from absearch.services import (
    CAMERA_PORTS,
    _http_probe,
    _http_title,
    _rtsp_describe_probe,
    _rtsp_probe,
    probe_port,
    rtsp_urls,
    service_name,
    split_ports,
    web_urls,
)


def test_split_ports_handles_ranges_and_junk():
    assert split_ports("22, 80, 8000-8002, 70000") == [22, 80, 8000, 8001, 8002]
    with pytest.raises(ValueError):
        split_ports("abc")


def test_service_name_detects_protocols():
    assert service_name(554, "RTSP/1.0 200 OK") == "rtsp"
    assert service_name(22, "SSH-2.0-OpenSSH_9.8") == "ssh"
    assert service_name(80, "HTTP/1.1 200 OK") == "http"
    assert service_name(8443, "HTTP/1.1 200 OK", tls=True) == "https"
    assert 554 in CAMERA_PORTS


def test_web_urls_prefer_standard_ports_and_require_http_banner_on_8000():
    ports = [
        PortInfo(80, service="http", banner="HTTP/1.1 200 OK"),
        PortInfo(443, service="https"),
        PortInfo(8000, service="camera-sdk", banner=""),
        PortInfo(8080, service="http", banner="HTTP/1.1 200 OK"),
    ]
    urls = web_urls("192.168.1.64", ports)
    assert "http://192.168.1.64" in urls
    assert "https://192.168.1.64" in urls
    assert "http://192.168.1.64:8080" in urls
    assert not any(":8000" in url for url in urls)


def test_rtsp_urls():
    ports = [PortInfo(554, service="rtsp"), PortInfo(8554, service="rtsp")]
    assert rtsp_urls("192.168.1.64", ports) == [
        "rtsp://192.168.1.64:554/",
        "rtsp://192.168.1.64:8554/",
    ]

# ---------------------------------------------------------------------------
# Real local protocol checks (loopback only; no external network)


def test_real_http_probe_banner_and_title():
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class Handler(BaseHTTPRequestHandler):
        def do_HEAD(self):  # noqa: N802
            self.send_response(200)
            self.send_header("Server", "UnitCam")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_GET(self):  # noqa: N802
            body = b"<html><head><title>Real Camera Admin</title></head><body>ok</body></html>"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, fmt: str, *args: object) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        host, port = server.server_address
        service, banner, _ = _http_probe(host, port, 2, False, False)
        assert service == "http"
        assert "HTTP/1.1 200 OK" in banner or "HTTP/1.0 200 OK" in banner
        assert "Server: UnitCam" in banner
        assert _http_title(host, port, 2, False) == "Real Camera Admin"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_real_rtsp_describe_auth_check_does_not_open_stream():
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    received: list[bytes] = []

    def respond() -> None:
        conn, _ = listener.accept()
        with conn:
            data = conn.recv(4096)
            received.append(data)
            conn.sendall(
                b"RTSP/1.0 401 Unauthorized\r\nCSeq: 1\r\n"
                b'WWW-Authenticate: Basic realm="camera"\r\n\r\n'
            )
        listener.close()

    thread = threading.Thread(target=respond, daemon=True)
    thread.start()
    try:
        metadata = _rtsp_describe_probe("127.0.0.1", port, 2)
        assert metadata["rtsp_status"] == 401
        assert metadata["rtsp_auth_required"] is True
        assert metadata["rtsp_unauthenticated"] is False
    finally:
        listener.close()
        thread.join(timeout=2)
    request = b"".join(received)
    assert request.startswith(b"DESCRIBE rtsp://127.0.0.1:" + str(port).encode() + b"/ RTSP/1.0")
    assert b"SETUP" not in request.upper()
    assert b"PLAY" not in request.upper()
    assert b"AUTHORIZATION" not in request.upper()


def test_real_rtsp_options_probe_does_not_open_stream():
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    received: list[bytes] = []

    def respond() -> None:
        conn, _ = listener.accept()
        with conn:
            data = conn.recv(4096)
            received.append(data)
            conn.sendall(b"RTSP/1.0 200 OK\r\nCSeq: 1\r\nPublic: OPTIONS\r\n\r\n")
        listener.close()

    thread = threading.Thread(target=respond, daemon=True)
    thread.start()
    try:
        service, banner = _rtsp_probe("127.0.0.1", port, 2)
        assert service == "rtsp"
        assert banner.startswith("RTSP/1.0 200 OK")
    finally:
        listener.close()
        thread.join(timeout=2)
    request = b"".join(received)
    assert request.startswith(b"OPTIONS rtsp://127.0.0.1:" + str(port).encode() + b"/ RTSP/1.0")
    assert b"DESCRIBE" not in request.upper()
    assert b"SETUP" not in request.upper()
    assert b"PLAY" not in request.upper()


@pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl not installed")
def test_real_https_probe_extracts_certificate_identity(tmp_path):
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    key = tmp_path / "key.pem"
    cert = tmp_path / "cert.pem"
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(key), "-out", str(cert), "-subj", "/CN=localhost",
            "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
            "-days", "1",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=20,
    )

    class Handler(BaseHTTPRequestHandler):
        def do_HEAD(self):  # noqa: N802
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, fmt: str, *args: object) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        host, port = server.server_address
        service, _, metadata = _http_probe(host, port, 3, True, True)
        assert service == "https"
        assert metadata["cert_cn"] == "localhost"
        assert metadata["cert_issuer"] == "localhost"
        assert "localhost" in metadata["cert_san"]
        assert "127.0.0.1" in metadata["cert_san"]
        assert metadata["cert_expires"]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_probe_port_closed_returns_none():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    assert probe_port("127.0.0.1", port, timeout=0.1) is None
