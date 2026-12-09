"""Local web server with report API; optional read-only LAN mode; rescan stays localhost."""

from __future__ import annotations

import ipaddress
import json
import os
import re
import subprocess
import threading
import webbrowser
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


def _is_loopback(value: str) -> bool:
    try:
        return ipaddress.ip_address(value).is_loopback
    except ValueError:
        return value in {"localhost", ""}


def _is_wsl() -> bool:
    if os.environ.get("WSL_DISTRO_NAME"):
        return True
    try:
        return "microsoft" in Path("/proc/version").read_text(encoding="utf-8").lower()
    except OSError:
        return False


def _lan_ips() -> list[str]:
    """Return likely phone-reachable LAN IPs (includes Windows host on WSL)."""

    ips: list[str] = []
    try:
        from .net import detect_interfaces

        for interface in detect_interfaces():
            ip = interface.ip
            if ipaddress.ip_address(ip).is_private and ip not in ips:
                ips.append(ip)
    except Exception:
        pass

    if _is_wsl():
        try:
            output = subprocess.run(
                ["ipconfig.exe"], capture_output=True, text=True, timeout=5, check=False
            ).stdout
        except (OSError, subprocess.SubprocessError):
            output = ""
        adapter_re = re.compile(r"(?:Ethernet|Wireless LAN) adapter\s+(?P<name>.+?):", re.I)
        adapters = list(adapter_re.finditer(output))
        for index, adapter in enumerate(adapters):
            name = adapter.group("name")
            if re.search(r"vEthernet\s*\(WSL", name, re.I):
                continue  # WSL's private switch address is not your phone-facing LAN IP
            start = adapter.end()
            end = adapters[index + 1].start() if index + 1 < len(adapters) else len(output)
            section = output[start:end]
            match = re.search(r"IPv4 Address[ .]*:\s*(\d+\.\d+\.\d+\.\d+)", section, re.I)
            if not match:
                continue
            ip = match.group(1)
            try:
                if ipaddress.ip_address(ip).is_private and ip not in ips:
                    ips.append(ip)
            except ValueError:
                pass
    return ips


def _lan_ip() -> str:
    ips = _lan_ips()
    return ips[0] if ips else ""


_STATUS: dict[str, object] = {
    "running": False,
    "message": "idle",
    "error": "",
    "last_path": "",
}


def _build_argv(config: dict, request_options: dict | None = None) -> list[str]:
    options = request_options or {}
    mode = str(options.get("mode") or "fast").lower()
    router = bool(config.get("router")) or mode == "router"
    fast = bool(config.get("fast")) or mode in {"fast", "router", "deep", "full", "compare"}
    deep = bool(config.get("deep")) or mode in {"deep", "router"}
    full_ports = bool(config.get("full_ports")) or mode == "full"
    camera_ports = bool(config.get("camera_ports")) or mode == "deep"
    bluetooth = bool(config.get("bluetooth", True))

    argv = [
        "--network", str(config.get("network", "")),
        "--yes", "--no-open", "--no-color", "--quiet",
        "--output", str(config.get("output", "inventory_reports")),
    ]
    if fast:
        argv.append("--fast")
    if router:
        argv.append("--router")
    if full_ports:
        argv.append("--full-ports")
    elif config.get("ports") and mode != "full":
        argv += ["--ports", ",".join(str(port) for port in config["ports"])]
    if camera_ports:
        argv.append("--camera-ports")
    if config.get("no_ports"):
        argv.append("--no-ports")
    argv.append("--services" if config.get("services", True) else "--no-services")
    if deep:
        argv += ["--deep", "--discovery-timeout", str(config.get("discovery_timeout", 2.5))]
    argv.append("--bluetooth" if bluetooth else "--no-bluetooth")
    argv += [
        "--bt-timeout", str(config.get("bt_timeout", 6)),
        "--timeout", str(config.get("timeout", 0.7)),
        "--workers", str(config.get("workers", 48)),
    ]
    for path in config.get("credentials", []) or []:
        argv += ["--credentials", str(path)]
    return argv


def _run_rescan(config: dict, current_dir: Path, request_options: dict | None = None) -> None:
    try:
        from .cli import main

        mode = str((request_options or {}).get("mode") or "fast")
        _STATUS["message"] = f"scanning: {mode}"
        _STATUS["error"] = ""
        code = main(_build_argv(config, request_options))
        _STATUS["message"] = "scan complete" if code == 0 else f"scan failed (exit {code})"
        try:
            latest = json.loads((Path(config.get("output", ".")) / "latest.json").read_text())
            _STATUS["last_path"] = latest.get("path", "")
        except (OSError, ValueError):
            _STATUS["last_path"] = str(current_dir)
    except Exception as exc:  # never crash the server because of a scan
        _STATUS["error"] = str(exc)[:300]
        _STATUS["message"] = "scan failed"
    finally:
        _STATUS["running"] = False


class ABSearchHandler(SimpleHTTPRequestHandler):
    def log_message(self, fmt: str, *args: object) -> None:  # noqa: A003
        pass

    def _send_json(self, payload: dict, status: int = 200) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path == "/api/status":
            self._send_json(_STATUS)
            return
        if path == "/api/report":
            report = Path(self.directory) / "report.json"
            try:
                data = json.loads(report.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                self._send_json({"error": str(exc)}, status=404)
                return
            self._send_json(data)
            return
        super().do_GET()

    def do_POST(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path != "/api/rescan":
            self._send_json({"error": "not found"}, status=404)
            return
        if not _is_loopback(self.client_address[0] if self.client_address else ""):
            self._send_json(
                {"ok": False, "error": "rescan is restricted to localhost"},
                status=403,
            )
            return
        if _STATUS.get("running"):
            self._send_json({"ok": False, "error": "a scan is already running"}, status=409)
            return

        try:
            content_length = int(self.headers.get("Content-Length", "0") or 0)
        except ValueError:
            content_length = 0
        request_options: dict = {}
        if content_length > 0:
            try:
                body = self.rfile.read(min(content_length, 65536))
                decoded = json.loads(body.decode("utf-8", errors="replace"))
                if isinstance(decoded, dict):
                    request_options = decoded
            except (ValueError, UnicodeError, json.JSONDecodeError):
                request_options = {}

        permission = str(request_options.get("permission") or "").strip().lower()
        if permission != "i have permission":
            self._send_json(
                {"ok": False, "error": "type 'i have permission' before scanning"},
                status=403,
            )
            return

        mode = str(request_options.get("mode") or "fast").lower()
        if mode not in {"fast", "router", "deep", "full", "compare"}:
            mode = "fast"
        request_options = {"mode": mode}

        config_path = Path(self.directory) / "scan-config.json"
        try:
            config = json.loads(config_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            self._send_json({"ok": False, "error": f"no scan config: {exc}"}, status=400)
            return
        _STATUS["running"] = True
        _STATUS["message"] = "starting…"
        _STATUS["error"] = ""
        _STATUS["last_path"] = ""
        threading.Thread(
            target=_run_rescan,
            args=(config, Path(self.directory), request_options),
            daemon=True,
        ).start()
        self._send_json({"ok": True, "message": "rescan started"}, status=202)


def serve_report(
    directory: Path,
    host: str = "127.0.0.1",
    port: int = 8765,
    open_browser: bool = True,
    block: bool = True,
) -> ThreadingHTTPServer:
    """Serve a report directory on localhost and return the HTTP server."""

    handler = partial(ABSearchHandler, directory=str(Path(directory)))
    server = ThreadingHTTPServer((host, port), handler)
    actual_port = server.server_address[1]
    url = f"http://127.0.0.1:{actual_port}/"
    print(f"\nAB Search dashboard on this computer: {url}")
    if host == "0.0.0.0":
        lan_ips = _lan_ips()
        if lan_ips:
            print("AB Search dashboard on phone/tablet (same network); try one of:")
            for ip in lan_ips:
                print(f"  http://{ip}:{actual_port}/")
        else:
            print("AB Search LAN mode: find this computer's IP and open http://<computer-ip>:" + str(actual_port) + "/ on your phone")
        print("(read-only from other devices; rescan is restricted to localhost; press Ctrl+C to stop)")
        if _is_wsl():
            print("WSL note: if a phone can't connect, WSL2 NAT needs a one-time Windows bridge.")
            repo = Path(__file__).resolve().parent.parent
            win_repo = ""
            try:
                win_repo = subprocess.run(
                    ["wslpath", "-w", str(repo)], capture_output=True, text=True, timeout=3, check=False
                ).stdout.strip()
            except (OSError, subprocess.SubprocessError):
                pass
            script = (win_repo + r"\scripts\Enable-WebLan-Windows.ps1") if win_repo else r".\scripts\Enable-WebLan-Windows.ps1"
            port_hint = actual_port
            print("  Option A (recommended): in ELEVATED PowerShell on Windows, run:")
            print(f'    powershell -ExecutionPolicy Bypass -File "{script}" -Port {port_hint}')
            print("  Option B: run that script with -Method mirrored, then `wsl --shutdown`.")
            print("  No login/credentials are needed for this local read-only dashboard.")
    else:
        print("(offline, localhost only - press Ctrl+C to stop)")
    if open_browser:
        try:
            webbrowser.open(url)
        except Exception:
            pass
    if block:
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("\nDashboard server stopped.")
        finally:
            server.server_close()
    return server
