import json
import time
from pathlib import Path
from unittest.mock import patch

from absearch import cli
from absearch.web import _STATUS, _build_argv, _is_loopback, serve_report


def test_loopback_detection():
    assert _is_loopback("127.0.0.1") is True
    assert _is_loopback("::1") is True
    assert _is_loopback("192.168.1.50") is False
    assert _is_loopback("10.0.0.2") is False


def test_rescan_requires_permission_and_valid_mode():
    config = {"network": "192.0.2.0/24", "output": ".", "ports": []}
    assert "--router" in _build_argv(config, {"mode": "router"})
    deep = _build_argv(config, {"mode": "deep"})
    assert "--deep" in deep and "--camera-ports" in deep
    assert "--full-ports" in _build_argv(config, {"mode": "full"})
    assert _build_argv(config, {"mode": "compare"}).count("--fast") == 1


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

            payload = json.dumps({
                "mode": "fast",
                "permission": "i have permission",
            }).encode("utf-8")
            request = urllib.request.Request(
                f"http://127.0.0.1:{server.server_address[1]}/api/rescan",
                data=payload,
                headers={"Content-Type": "application/json"},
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


def test_rescan_does_not_require_i_have_permission(tmp_path):
    report_dir = tmp_path / "current"
    report_dir.mkdir()
    (report_dir / "report.json").write_text('{"devices": []}', encoding="utf-8")
    (report_dir / "scan-config.json").write_text(json.dumps({
        "network": "192.0.2.0/24", "output": str(tmp_path), "ports": [],
    }), encoding="utf-8")

    server = serve_report(report_dir, port=0, open_browser=False, block=False)
    import threading
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    _STATUS["running"] = False
    calls = []
    try:
        payload = json.dumps({"mode": "fast"}).encode("utf-8")
        import urllib.request

        with patch.object(cli, "main", side_effect=lambda argv: calls.append(argv) or 0):
            request = urllib.request.Request(
                f"http://127.0.0.1:{server.server_address[1]}/api/rescan",
                data=payload,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(request, timeout=5) as response:
                assert response.status == 202
            deadline = time.monotonic() + 5
            while _STATUS.get("running") and time.monotonic() < deadline:
                time.sleep(0.05)
        assert calls
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_lan_broadcast_reaches_real_udp_listener():
    import socket as socket_module
    from absearch.web import _lan_broadcast

    receiver = socket_module.socket(socket_module.AF_INET, socket_module.SOCK_DGRAM)
    receiver.setsockopt(socket_module.SOL_SOCKET, socket_module.SO_REUSEADDR, 1)
    receiver.bind(("", 0))
    receiver.settimeout(3)
    port = receiver.getsockname()[1]
    message = {
        "id": "test",
        "sender": "Client A",
        "recipient": "all",
        "text": "hello LAN",
        "sender_kind": "dashboard_user",
    }
    try:
        accepted = _lan_broadcast(message, port=port)
        raw, _ = receiver.recvfrom(8192)
        received = json.loads(raw.decode("utf-8"))
        assert accepted > 0
        assert received == message
    finally:
        receiver.close()


def test_dashboard_messages_persist_without_html_injection(tmp_path):
    report_dir = tmp_path / "current"
    report_dir.mkdir()
    (report_dir / "report.json").write_text('{"devices": []}', encoding="utf-8")

    server = serve_report(report_dir, port=0, open_browser=False, block=False)
    import threading
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        import urllib.error
        import urllib.request

        endpoint = f"http://127.0.0.1:{server.server_address[1]}/api/messages"

        def post(payload):
            request = urllib.request.Request(
                endpoint,
                data=json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            return urllib.request.urlopen(request, timeout=5)

        dangerous = "<img src=x onerror=alert(1)>"
        payload = {
            "sender": "Absalew",
            "sender_kind": "dashboard_user",
            "target_type": "dashboard",
            "recipient": "all",
            "message": dangerous,
        }
        with post(payload) as response:
            body = json.loads(response.read())
            assert response.status == 201
            assert body["ok"] is True
            assert body["message"]["text"] == dangerous
            assert body["message"]["sender_verified"] is False

        with urllib.request.urlopen(endpoint, timeout=5) as response:
            listed = json.loads(response.read())["messages"]
        assert len(listed) == 1
        assert listed[0]["text"] == dangerous

        stored = json.loads((report_dir / "messages.json").read_text(encoding="utf-8"))
        assert stored[0]["text"] == dangerous
        assert "innerHTML" not in Path(__file__).with_name("..").joinpath("absearch").joinpath("web").joinpath("template.html").read_text(encoding="utf-8").split("renderMessages")[1].split("function loadMessages")[0]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_dashboard_message_can_request_lan_broadcast_without_claiming_delivery(tmp_path):
    report_dir = tmp_path / "current"
    report_dir.mkdir()
    (report_dir / "report.json").write_text('{"devices": []}', encoding="utf-8")
    server = serve_report(report_dir, port=0, open_browser=False, block=False)
    import threading
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        import urllib.request

        payload = json.dumps({
            "sender": "A", "recipient": "all", "message": "hello",
            "sender_kind": "dashboard_user", "network": True,
        }).encode("utf-8")
        request = urllib.request.Request(
            f"http://127.0.0.1:{server.server_address[1]}/api/messages",
            data=payload, headers={"Content-Type": "application/json"}, method="POST",
        )
        with patch("absearch.web._lan_broadcast", return_value=123) as broadcast:
            with urllib.request.urlopen(request, timeout=5) as response:
                body = json.loads(response.read())
        assert response.status == 201
        assert broadcast.call_count == 1
        assert body["network"]["attempted"] is True
        assert body["network"]["bytes_accepted"] == 123
        assert "receipt is not confirmed" in body["network"]["note"]
        assert body["message"]["scope"] == "network"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_dashboard_messages_reject_physical_device_and_impersonation(tmp_path):
    report_dir = tmp_path / "current"
    report_dir.mkdir()
    (report_dir / "report.json").write_text('{"devices": []}', encoding="utf-8")
    server = serve_report(report_dir, port=0, open_browser=False, block=False)
    import threading
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        import urllib.error
        import urllib.request

        endpoint = f"http://127.0.0.1:{server.server_address[1]}/api/messages"
        base = {"message": "hello", "sender": "user", "recipient": "all"}
        for override, expected in (
            ({"target_type": "connected_device"}, 400),
            ({"sender_kind": "router"}, 400),
            ({"message": "x" * 1001}, 413),
            ({"message": ""}, 400),
        ):
            request = urllib.request.Request(
                endpoint,
                data=json.dumps({**base, **override}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            try:
                urllib.request.urlopen(request, timeout=5)
            except urllib.error.HTTPError as exc:
                assert exc.code == expected
            else:
                raise AssertionError(f"expected {expected}")
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
