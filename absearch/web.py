"""Localhost-only web server with report API and a real rescan button."""

from __future__ import annotations

import json
import threading
import webbrowser
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

_STATUS: dict[str, object] = {
    "running": False,
    "message": "idle",
    "error": "",
    "last_path": "",
}


def _build_argv(config: dict) -> list[str]:
    argv = [
        "--network", str(config.get("network", "")),
        "--yes", "--no-open", "--no-color", "--quiet",
        "--output", str(config.get("output", "inventory_reports")),
    ]
    if config.get("full_ports"):
        argv.append("--full-ports")
    elif config.get("ports"):
        argv += ["--ports", ",".join(str(port) for port in config["ports"])]
    if config.get("camera_ports"):
        argv.append("--camera-ports")
    if config.get("no_ports"):
        argv.append("--no-ports")
    argv.append("--services" if config.get("services", True) else "--no-services")
    if config.get("deep"):
        argv += ["--deep", "--discovery-timeout", str(config.get("discovery_timeout", 2.5))]
    argv.append("--bluetooth" if config.get("bluetooth", True) else "--no-bluetooth")
    argv += [
        "--bt-timeout", str(config.get("bt_timeout", 6)),
        "--timeout", str(config.get("timeout", 0.7)),
        "--workers", str(config.get("workers", 48)),
    ]
    for path in config.get("credentials", []) or []:
        argv += ["--credentials", str(path)]
    return argv


def _run_rescan(config: dict, current_dir: Path) -> None:
    try:
        from .cli import main

        _STATUS["message"] = "scanning network…"
        _STATUS["error"] = ""
        code = main(_build_argv(config))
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
        if _STATUS.get("running"):
            self._send_json({"ok": False, "error": "a scan is already running"}, status=409)
            return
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
        threading.Thread(target=_run_rescan, args=(config, Path(self.directory)), daemon=True).start()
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
    url = f"http://{host}:{actual_port}/"
    print(f"\nAB Search dashboard: {url}")
    print("(offline, localhost only — press Ctrl+C to stop)")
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
