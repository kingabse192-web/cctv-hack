import json
import time
from pathlib import Path
from unittest.mock import patch

from absearch import cli
from absearch.web import _STATUS, _is_loopback, serve_report


def test_loopback_detection():
    assert _is_loopback("127.0.0.1") is True
    assert _is_loopback("::1") is True
    assert _is_loopback("192.168.1.50") is False
    assert _is_loopback("10.0.0.2") is False


def test_rescan_endpoint_starts_real_scan(tmp_path):
    report_dir = tmp_path / "current"
    report_dir.mkdir()
    (report_dir / "report.json").write_text('{"summary": {"total": 0}}', encoding="utf-8")
    config = {
        "network": "192.0.2.0/24",
        "output": str(tmp_path),
        "services": True,
        "bluetooth": False,
        "ports": [22, 80],
        "credentials": [],
    }
    (report_dir / "scan-config.json").write_text(json.dumps(config), encoding="utf-8")
    (tmp_path / "latest.json").write_text('{"path": "scan-test"}', encoding="utf-8")

    calls = []

    def fake_main(argv):
        calls.append(argv)
        return 0

    server = serve_report(report_dir, port=0, open_browser=False, block=False)
    import threading
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with patch.object(cli, "main", side_effect=fake_main):
            import urllib.request

            request = urllib.request.Request(
                f"http://127.0.0.1:{server.server_address[1]}/api/rescan",
                method="POST",
            )
            with urllib.request.urlopen(request, timeout=5) as response:
                body = json.loads(response.read())
                assert response.status == 202
                assert body["ok"] is True

            deadline = time.monotonic() + 5
            while _STATUS.get("running") and time.monotonic() < deadline:
                time.sleep(0.05)

            assert calls, "rescan should call cli.main"
            argv = calls[0]
            assert argv[argv.index("--network") + 1] == "192.0.2.0/24"
            assert "--yes" in argv
            assert "--web" not in argv
            assert _STATUS["running"] is False
            assert _STATUS["message"] == "scan complete"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
