"""Safe TCP service checks used by the inventory scanner.

Only a TCP connect and, optionally, a harmless protocol greeting are sent:

* HTTP: ``HEAD / HTTP/1.0``
* RTSP: ``OPTIONS rtsp://... RTSP/1.0``
* RTSP (deep mode): credential-less ``DESCRIBE``; read only response headers,
  never ``SETUP`` or ``PLAY``
* Other services: read the banner the server volunteers

No credentials are sent, no authentication is attempted, and no video stream
is requested.
"""

from __future__ import annotations

import re
import socket
import ssl
from concurrent.futures import ThreadPoolExecutor, as_completed
from .models import PortInfo

COMMON_PORTS: tuple[int, ...] = (
    21, 22, 23, 25, 53, 80, 110, 139, 143, 443,
    445, 554, 631, 1883, 1900, 3389, 3702, 5000,
    5900, 8000, 8080, 8081, 8443, 8554, 8888, 8899,
    9000, 34567, 37777,
)

CAMERA_PORTS: tuple[int, ...] = (
    80, 443, 554, 8000, 8080, 8443, 8554, 8899, 34567, 3702, 37777,
)

WEB_PORTS: tuple[int, ...] = (80, 443, 8000, 8080, 8081, 8443, 8888, 9000)
RTSP_PORTS: tuple[int, ...] = (554, 8554)

SERVICE_BY_PORT: dict[int, str] = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    80: "http",
    110: "pop3",
    139: "netbios",
    143: "imap",
    443: "https",
    445: "smb",
    554: "rtsp",
    631: "ipp",
    1883: "mqtt",
    1900: "ssdp",
    3389: "rdp",
    3702: "onvif",
    5000: "upnp",
    5900: "vnc",
    8000: "http-alt",
    8080: "http-alt",
    8081: "http-alt",
    8443: "https-alt",
    8554: "rtsp",
    8888: "http-alt",
    8899: "camera-web",
    9000: "http-alt",
    34567: "camera-sdk",
    37777: "dahua-sdk",
}

_CAMERA_HINTS = (
    "hikvision", "dahua", "axis", "reolink", "amcrest", "foscam",
    "uniview", "sunell", "vivotek", "bosch security", "hanwha",
    "wisenet", "tapo", "wyze", "arlo", "ezviz", "annke", "lorex",
    "swann", "avigilon", "pelco", "mobotix", "geovision",
)

_TLS_PORTS = {443, 8443}
_HTTP_PORTS = {80, 8000, 8080, 8081, 8888, 9000}


def _safe_snippet(value: bytes | str, limit: int = 180) -> str:
    if isinstance(value, bytes):
        text = value.decode("latin-1", errors="replace")
    else:
        text = value
    text = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", text)
    text = "".join(char if char.isprintable() or char in "\r\n\t" else " " for char in text)
    text = " ".join(text.split())
    return text[:limit]


def _server_header(banner: str) -> str:
    match = re.search(r"(?i)\bserver\s*:\s*([^\r\n]+)", banner)
    return match.group(1).strip() if match else ""


def service_name(port: int, banner: str = "", tls: bool = False) -> str:
    base = SERVICE_BY_PORT.get(port, "unknown")
    lowered = banner.lower()
    if "rtsp/" in lowered or "rtsp" in lowered and port in RTSP_PORTS:
        return "rtsp"
    if lowered.startswith("ssh-"):
        return "ssh"
    if lowered.startswith("220") or "ftp" in lowered and port == 21:
        return "ftp"
    if "http/" in lowered:
        return "https" if tls or port in _TLS_PORTS else "http"
    if port in _TLS_PORTS:
        return "https" if not banner else base
    return base


def is_camera_service(port: int, service: str, banner: str) -> bool:
    if port in CAMERA_PORTS and port not in {80, 443, 8080, 8443}:
        return True
    if service == "rtsp":
        return True
    lowered = (service + " " + banner).lower()
    return any(hint in lowered for hint in _CAMERA_HINTS)


def _cert_metadata(cert: dict) -> dict[str, str]:
    def common_name(parts) -> str:
        for key, value in parts or ():
            if key == "commonName":
                return str(value)[:120]
        return ""

    subject = common_name(cert.get("subject"))
    issuer = common_name(cert.get("issuer"))
    sans = [
        str(value)
        for key, value in cert.get("subjectAltName", ()) or ()
        if key in {"DNS", "IP Address"}
    ][:4]
    metadata: dict[str, str] = {}
    if subject:
        metadata["cert_cn"] = subject
    if issuer:
        metadata["cert_issuer"] = issuer
    if sans:
        metadata["cert_san"] = ", ".join(sans)
    if cert.get("notAfter"):
        metadata["cert_expires"] = str(cert["notAfter"])[:60]
    return metadata


def _cert_metadata_from_der(der: bytes) -> dict[str, str]:
    """Decode certificate identity fields without trusting or verifying it."""

    if not der:
        return {}
    try:
        from cryptography import x509
    except Exception:
        return {}
    try:
        certificate = x509.load_der_x509_certificate(der)
    except Exception:
        return {}

    def common_name(name: object) -> str:
        try:
            attributes = name.get_attributes_for_oid(x509.NameOID.COMMON_NAME)  # type: ignore[attr-defined]
        except Exception:
            return ""
        return str(attributes[0].value)[:120] if attributes else ""

    sans: list[str] = []
    try:
        extension = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        values = extension.value
        for value in values.get_values_for_type(x509.DNSName):
            sans.append(str(value))
        for value in values.get_values_for_type(x509.IPAddress):
            sans.append(str(value))
    except Exception:
        pass

    expires = getattr(certificate, "not_valid_after_utc", None) or getattr(certificate, "not_valid_after", None)
    metadata: dict[str, str] = {}
    subject = common_name(certificate.subject)
    issuer = common_name(certificate.issuer)
    if subject:
        metadata["cert_cn"] = subject
    if issuer:
        metadata["cert_issuer"] = issuer
    if sans:
        metadata["cert_san"] = ", ".join(sans[:4])
    if expires:
        metadata["cert_expires"] = expires.isoformat()[:60]
    return metadata


def tls_certificate(host: str, port: int = 443, timeout: float = 1.0) -> dict[str, str]:
    """Read (but never validate or pin) a TLS certificate for identification."""

    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            with context.wrap_socket(sock, server_hostname=host) as tls_sock:
                der = tls_sock.getpeercert(binary_form=True) or b""
                return _cert_metadata_from_der(der) or _cert_metadata(tls_sock.getpeercert() or {})
    except Exception:
        return {}


def _http_probe(
    host: str, port: int, timeout: float, tls: bool, deep: bool = False
) -> tuple[str, str, dict[str, str]]:
    request = f"HEAD / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: absearch\r\nConnection: close\r\n\r\n".encode()
    raw = b""
    metadata: dict[str, str] = {}
    if tls:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            with context.wrap_socket(sock, server_hostname=host) as tls_sock:
                if deep:
                    der = tls_sock.getpeercert(binary_form=True) or b""
                    metadata = _cert_metadata_from_der(der) or _cert_metadata(
                        tls_sock.getpeercert() or {}
                    )
                tls_sock.sendall(request)
                raw = tls_sock.recv(4096)
    else:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(request)
            raw = sock.recv(4096)
    banner = _safe_snippet(raw)
    metadata.update(_http_header_metadata(raw))
    service = "https" if tls or banner.startswith("HTTP/") and port in _TLS_PORTS else "http"
    if not banner.startswith("HTTP/"):
        service = "https" if tls else SERVICE_BY_PORT.get(port, "http-alt")
    return service, banner, metadata


def _rtsp_probe(host: str, port: int, timeout: float) -> tuple[str, str]:
    request = (
        f"OPTIONS rtsp://{host}:{port}/ RTSP/1.0\r\n"
        "CSeq: 1\r\n"
        "User-Agent: absearch\r\n"
        "\r\n"
    ).encode()
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(request)
        raw = sock.recv(1024)
    banner = _safe_snippet(raw)
    return ("rtsp" if banner.startswith("RTSP/") else "rtsp-ish"), banner


def _rtsp_describe_probe(host: str, port: int, timeout: float) -> dict[str, object]:
    """Check RTSP DESCRIBE auth *without* credentials or streaming.

    Only the response status line and headers are inspected.  No SETUP or PLAY
    request is sent, and no media/stream data is used.
    """

    request = (
        f"DESCRIBE rtsp://{host}:{port}/ RTSP/1.0\r\n"
        "CSeq: 1\r\n"
        "User-Agent: absearch\r\n"
        "Accept: application/sdp\r\n"
        "\r\n"
    ).encode()
    raw = bytearray()
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(request)
        while len(raw) < 8192:
            chunk = sock.recv(1)
            if not chunk:
                break
            raw.extend(chunk)
            if raw.endswith(b"\r\n\r\n") or raw.endswith(b"\n\n"):
                break
    header_blob = raw.decode("latin-1", errors="replace")
    first_line = header_blob.splitlines()[0].strip() if header_blob.splitlines() else ""
    match = re.search(r"RTSP/\d+\.\d+\s+(\d{3})", first_line, re.I)
    status = int(match.group(1)) if match else 0
    www_authenticate = re.search(r"(?i)\bWWW-Authenticate\s*:", header_blob) is not None
    auth_required = status in {401, 403} or www_authenticate
    return {
        "rtsp_status": status,
        "rtsp_unauthenticated": status == 200,
        "rtsp_auth_required": auth_required,
    }


def _http_header_metadata(raw: bytes) -> dict[str, str]:
    """Extract non-sensitive public HTTP response headers."""

    header_blob = raw.split(b"\r\n\r\n", 1)[0].split(b"\n\n", 1)[0].decode("latin-1", errors="replace")
    lines = header_blob.splitlines()
    metadata: dict[str, str] = {}
    if lines:
        match = re.match(r"HTTP/\d+(?:\.\d+)?\s+(\d{3})(?:\s+(.*))?", lines[0].strip(), re.I)
        if match:
            metadata["http_status"] = match.group(1)
            if match.group(2):
                metadata["http_status_text"] = match.group(2).strip()[:80]
    wanted = {
        "server": "http_server",
        "content-type": "http_content_type",
        "x-powered-by": "x_powered_by",
        "www-authenticate": "www_authenticate",
        "location": "location",
        "x-generator": "x_generator",
        "x-aspnet-version": "x_aspnet_version",
        "x-version": "x_version",
    }
    for line in lines[1:]:
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        output_key = wanted.get(key.strip().lower())
        if output_key and value.strip():
            metadata[output_key] = _safe_snippet(value.strip(), limit=120)
    return metadata


def _http_title(host: str, port: int, timeout: float, tls: bool) -> str:
    """Fetch a tiny HTTP body and extract the HTML <title> (no auth sent)."""

    request = f"GET / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: absearch\r\nConnection: close\r\n\r\n".encode()
    raw = b""
    if tls:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            with context.wrap_socket(sock, server_hostname=host) as tls_sock:
                tls_sock.sendall(request)
                while len(raw) < 8192:
                    chunk = tls_sock.recv(4096)
                    if not chunk:
                        break
                    raw += chunk
    else:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(request)
            while len(raw) < 8192:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                raw += chunk
    text = raw.decode("utf-8", errors="replace")
    match = re.search(r"<title[^>]*>(.*?)</title>", text, re.I | re.S)
    if match:
        return _safe_snippet(match.group(1), limit=120)
    # No <title>, but real body/links often identify the software.  Keep this
    # as an observed clue; never infer it without finding actual content.
    body = text.split("\r\n\r\n", 1)[-1].split("\n\n", 1)[-1]
    real_clues = (
        (r"enterprisedb\.com", "EnterpriseDB"),
        (r"\bedblogo\b", "EnterpriseDB logo"),
        (r"server is up and running", "Server is up and running"),
        (r"synology", "Synology"),
        (r"qnap", "QNAP"),
        (r"diskstation", "Synology DiskStation"),
        (r"apache\s+(?:httpd\s+)?server", "Apache"),
    )
    for pattern, clue in real_clues:
        if re.search(pattern, body, re.I):
            return clue
    return ""


def _passive_banner(host: str, port: int, timeout: float) -> str:
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(min(timeout, 0.6))
        try:
            return _safe_snippet(sock.recv(512))
        except socket.timeout:
            return ""


def probe_port(
    host: str,
    port: int,
    timeout: float = 0.7,
    grab_banner: bool = False,
    deep: bool = False,
) -> PortInfo | None:
    """Check one TCP port.  Returns ``None`` when the port is closed/filtered."""

    try:
        with socket.create_connection((host, port), timeout=timeout):
            pass
    except (OSError, socket.timeout):
        return None

    service = SERVICE_BY_PORT.get(port, "unknown")
    banner = ""
    metadata: dict[str, object] = {}
    tls = port in _TLS_PORTS

    if grab_banner:
        try:
            if port in _HTTP_PORTS or port in _TLS_PORTS:
                service, banner, metadata = _http_probe(host, port, timeout, tls, deep)
            elif port in RTSP_PORTS:
                service, banner = _rtsp_probe(host, port, timeout)
                if deep:
                    try:
                        metadata.update(_rtsp_describe_probe(host, port, timeout))
                    except (OSError, socket.timeout, ValueError):
                        metadata["rtsp_auth_check_failed"] = True
            elif port in {21, 22, 23, 25, 110, 143}:
                banner = _passive_banner(host, port, timeout)
                service = service_name(port, banner, tls)
        except (OSError, socket.timeout, ssl.SSLError):
            # The port is open even if it did not answer our polite probe.
            banner = ""
            service = SERVICE_BY_PORT.get(port, "unknown")

    if (
        deep
        and grab_banner
        and service in {"http", "https", "http-alt", "https-alt", "camera-web"}
    ):
        try:
            title = _http_title(host, port, timeout, tls or port in _TLS_PORTS)
            if title:
                metadata["http_title"] = title
        except (OSError, socket.timeout, ssl.SSLError):
            pass

    return PortInfo(
        port=port,
        protocol="tcp",
        service=service,
        state="open",
        banner=banner,
        metadata=metadata,
    )


def probe_ports(
    hosts: list[str],
    ports: tuple[int, ...] | list[int] = COMMON_PORTS,
    timeout: float = 0.7,
    grab_banners: bool = False,
    workers: int = 48,
    deep: bool = False,
) -> dict[str, list[PortInfo]]:
    """Probe many host/port pairs concurrently."""

    results: dict[str, list[PortInfo]] = {host: [] for host in hosts}
    tasks = [(host, int(port)) for host in hosts for port in ports]
    if not tasks:
        return results

    with ThreadPoolExecutor(max_workers=max(1, min(workers, len(tasks)))) as pool:
        futures = {
            pool.submit(probe_port, host, port, timeout, grab_banners, deep): (host, port)
            for host, port in tasks
        }
        for future in as_completed(futures):
            host, port = futures[future]
            try:
                info = future.result()
            except Exception:
                info = None
            if info is not None:
                results[host].append(info)

    for host in results:
        results[host].sort(key=lambda item: item.port)
    return results


def web_urls(ip: str, ports: list[PortInfo]) -> list[str]:
    urls: list[str] = []
    for info in ports:
        if info.state != "open":
            continue
        if not (
            info.port in _HTTP_PORTS
            or info.port in _TLS_PORTS
            or info.service in {"http", "https", "http-alt", "https-alt"}
        ):
            continue
        # Port 8000/9000 is often a vendor SDK port.  Include it only when
        # the HTTP probe actually saw a web server.
        if info.port in {8000, 9000} and not info.banner.startswith("HTTP/"):
            continue
        scheme = "https" if info.port in _TLS_PORTS or info.service.startswith("https") else "http"
        default_port = (scheme == "https" and info.port == 443) or (scheme == "http" and info.port == 80)
        url = f"{scheme}://{ip}" if default_port else f"{scheme}://{ip}:{info.port}"
        if url not in urls:
            urls.append(url)
    # Prefer standard ports first, then nicer-looking URLs.
    urls.sort(key=lambda value: (":443" in value, ":80" in value, len(value)))
    return urls


def rtsp_urls(ip: str, ports: list[PortInfo]) -> list[str]:
    urls: list[str] = []
    for info in ports:
        if info.state != "open":
            continue
        if info.port in RTSP_PORTS or info.service == "rtsp":
            url = f"rtsp://{ip}:{info.port}/"
            if url not in urls:
                urls.append(url)
    return urls


def split_ports(value: str) -> list[int]:
    """Parse ``22,80,8000-8010`` into a sorted list of valid ports."""

    ports: set[int] = set()
    for chunk in value.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "-" in chunk:
            start_text, end_text = chunk.split("-", 1)
            try:
                start, end = int(start_text), int(end_text)
            except ValueError as exc:
                raise ValueError(f"Invalid port range {chunk!r}") from exc
            if start > end:
                start, end = end, start
            ports.update(range(max(1, start), min(65535, end) + 1))
        else:
            try:
                port = int(chunk)
            except ValueError as exc:
                raise ValueError(f"Invalid port {chunk!r}") from exc
            if 1 <= port <= 65535:
                ports.add(port)
    return sorted(ports)
