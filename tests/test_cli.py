import json

from absearch.cli import _selected_ports, build_parser, main


def test_parser_defaults_and_options():
    parser = build_parser()
    args = parser.parse_args([])
    assert args.format == "json,csv,html"
    assert args.bluetooth is True
    assert args.services is True
    assert args.output == "inventory_reports"
    assert args.local_subnet is False
    assert args.web_lan is False
    assert parser.parse_args(["--web-lan"]).web_lan is True
    assert parser.parse_args(["--local-subnet"]).local_subnet is True
    args = parser.parse_args(["--no-bluetooth", "--no-services", "--camera-ports"])
    assert args.bluetooth is False
    assert args.services is False
    assert args.camera_ports is True
    advanced = parser.parse_args(["--deep", "--baseline", "old.json", "--watch", "60"])
    assert advanced.deep is True
    assert advanced.baseline == "old.json"
    assert advanced.watch == 60


def test_fast_mode_uses_real_essential_ports():
    parser = build_parser()
    args = parser.parse_args(["--fast"])
    assert args.fast is True
    ports = _selected_ports(args)
    assert len(ports) < 29
    assert {22, 80, 443, 554, 445, 3389}.issubset(set(ports))
    assert all(1 <= port <= 65535 for port in ports)


def test_full_ports_and_local_subnet_guard():
    parser = build_parser()
    args = parser.parse_args(["--full-ports", "--yes"])
    assert args.full_ports is True
    assert len(_selected_ports(args)) == 65535
    args = parser.parse_args(["--network", "8.8.8.0/24", "--yes"])
    assert args.allow_external is False


def test_external_network_is_refused(tmp_path, capsys):
    code = main([
        "--network", "8.8.8.0/24", "--yes", "--no-color",
        "--output", str(tmp_path / "reports"),
    ])
    assert code == 2
    assert "does not overlap" in capsys.readouterr().out


def test_no_bluetooth_omits_intentionally_skipped_note(tmp_path, monkeypatch, capsys):
    from absearch import net
    from absearch.net import Interface

    monkeypatch.setattr(net, "gateway_for_network", lambda *a, **k: "192.0.2.1")
    import absearch.cli as cli_module

    monkeypatch.setattr(cli_module, "discover_hosts", lambda *a, **k: [])
    monkeypatch.setattr(cli_module, "probe_ports", lambda *a, **k: {})
    monkeypatch.setattr(cli_module, "detect_interfaces", lambda *a, **k: [Interface(
        name="eth0", ip="192.0.2.10", netmask="255.255.255.0",
        cidr="192.0.2.0/24", is_up=True, gateway="192.0.2.1",
    )])
    code = cli_module.main([
        "--network", "192.0.2.0/24", "--yes", "--no-bluetooth",
        "--no-color", "--output", str(tmp_path / "reports"),
    ])
    assert code == 0
    output = capsys.readouterr().out
    assert "skipped by user" not in output
    assert "Bluetooth scan skipped" not in output


def test_scan_authorization_is_separate_from_router_login(monkeypatch):
    from absearch.cli import require_authorization

    monkeypatch.setattr("builtins.input", lambda _prompt="": "i am authorized to scan")
    assert require_authorization(False, None) is True
    monkeypatch.setattr("builtins.input", lambda _prompt="": "I HAVE PERMISSION")
    assert require_authorization(False, None) is False
    monkeypatch.setattr("builtins.input", lambda _prompt="": "ok")
    assert require_authorization(False, None) is False


def test_open_router_management_opens_but_never_sends_credentials(monkeypatch, capsys):
    from absearch.credentials import CredentialStore, parse_credential_line

    pair = parse_credential_line("admin | admin")
    store = CredentialStore([pair] if pair else [])
    router = __import__("absearch.models", fromlist=["Device"]).Device(
        ip="192.0.2.1", vendor="TP-Link", web=["http://192.0.2.1/"],
    )
    opened = []
    monkeypatch.setattr("webbrowser.open", lambda url: opened.append(url))
    from absearch.cli import open_router_management

    open_router_management(router, store, console=None, permission_confirmed=True)
    assert opened == ["http://192.0.2.1/"]
    output = capsys.readouterr().out.lower()
    assert "manual" in output
    assert "no password was sent, tested, or entered automatically" in output
    assert "admin" in output


def test_open_router_management_requires_i_have_permission(monkeypatch):
    from absearch.cli import open_router_management
    from absearch.credentials import CredentialStore
    from absearch.models import Device

    opened = []
    monkeypatch.setattr("builtins.input", lambda _prompt="": "i have permission")
    monkeypatch.setattr("webbrowser.open", lambda url: opened.append(url))
    open_router_management(Device(ip="192.0.2.1", web=["http://192.0.2.1/"]), CredentialStore(), None)
    assert opened == ["http://192.0.2.1/"]

    opened.clear()
    monkeypatch.setattr("builtins.input", lambda _prompt="": "no")
    open_router_management(Device(ip="192.0.2.1", web=["http://192.0.2.1/"]), CredentialStore(), None)
    assert opened == []


def test_router_mode_scans_only_gateway(monkeypatch):
    from types import SimpleNamespace
    from absearch.cli import _collect_devices
    from absearch.credentials import CredentialStore
    from absearch.net import HostRecord, parse_network

    def fail_discover(*a, **k):
        raise AssertionError("router mode must not sweep the whole subnet")

    monkeypatch.setattr("absearch.cli.discover_hosts", fail_discover)
    monkeypatch.setattr("absearch.cli.arp_table", lambda: {
        "192.0.2.1": HostRecord(ip="192.0.2.1", mac="50:C7:BF:12:34:56", vendor="TP-Link")
    })
    monkeypatch.setattr("absearch.cli.reverse_dns", lambda _ip: "router.lan")
    args = SimpleNamespace(
        router=True, deep=False, quiet=True, fast=True, timeout=0.1,
        services=False, workers=4, no_ports=True, full_ports=False,
        ports=None, camera_ports=False,
    )
    devices = _collect_devices(
        args, parse_network("192.0.2.0/24"), "192.0.2.1", CredentialStore(), None
    )
    assert len(devices) == 1
    router = devices[0]
    assert router.ip == "192.0.2.1"
    assert router.is_gateway is True
    assert router.mac == "50:C7:BF:12:34:56"
    assert router.vendor == "TP-Link"
    assert router.hostname == "router.lan"


def test_open_management_page_opens_only_user_selected_web_url(monkeypatch, capsys):
    from absearch.credentials import CredentialStore
    from absearch.models import Device

    device = Device(ip="192.0.2.5", vendor="Hikvision", web=["http://192.0.2.5/"], rtsp=["rtsp://192.0.2.5:554/"])
    opened = []
    monkeypatch.setattr("builtins.input", lambda _prompt="": "1")
    monkeypatch.setattr("webbrowser.open", lambda url: opened.append(url))
    from absearch.cli import open_management_page

    open_management_page([device], CredentialStore(), console=None)
    assert opened == ["http://192.0.2.5/"]
    output = capsys.readouterr().out
    assert "manual login only" in output.lower()


def test_web_home_autoscan_starts_real_fast_scan(tmp_path, monkeypatch):
    from absearch import net
    from absearch.cli import _start_web_home

    monkeypatch.setattr("absearch.cli._select_network", lambda *a, **k: (net.parse_network("192.0.2.0/24"), "192.0.2.1"))
    calls = []
    monkeypatch.setattr("absearch.web._run_rescan", lambda config, current_dir, request_options=None: calls.append((config, current_dir, request_options)))
    monkeypatch.setattr("absearch.web.serve_report", lambda directory, **kw: None)

    parser = build_parser()
    args = parser.parse_args([
        "--web-home", "--autoscan", "--local-subnet", "--fast", "--no-bluetooth",
        "--no-color", "--output", str(tmp_path / "reports"),
    ])
    assert _start_web_home(args, None) == 0
    assert len(calls) == 1
    config, current, request_options = calls[0]
    assert config["network"] == "192.0.2.0/24"
    assert request_options == {"mode": "fast"}
    assert current.name == "current"


def test_web_home_opens_ready_dashboard_without_scanning(tmp_path, monkeypatch):
    from absearch import net
    from absearch.cli import _start_web_home

    monkeypatch.setattr(net, "gateway_for_network", lambda *a, **k: "192.0.2.1")
    monkeypatch.setattr("absearch.cli._select_network", lambda *a, **k: (net.parse_network("192.0.2.0/24"), "192.0.2.1"))
    monkeypatch.setattr("absearch.cli.discover_hosts", lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not scan")))
    served = []
    monkeypatch.setattr("absearch.web.serve_report", lambda directory, **kw: served.append((directory, kw)))

    parser = build_parser()
    args = parser.parse_args([
        "--web-home", "--local-subnet", "--fast", "--no-bluetooth",
        "--no-color", "--output", str(tmp_path / "reports"),
    ])
    assert _start_web_home(args, None) == 0

    current = tmp_path / "reports" / "current"
    report = json.loads((current / "report.json").read_text(encoding="utf-8"))
    assert report["devices"] == []
    assert report["summary"]["total"] == 0
    assert report["meta"]["scan_state"] == "ready"
    assert report["meta"]["network"] == "192.0.2.0/24"
    assert report["safety"]["credential_attempts"] == 0
    assert not report["diff"]
    config = json.loads((current / "scan-config.json").read_text(encoding="utf-8"))
    assert config["network"] == "192.0.2.0/24"
    html = (current / "index.html").read_text(encoding="utf-8")
    assert "Choose what to check" in html
    assert 'id="feature-menu"' in html
    assert 'id="feature-tabs"' in html
    for mode in ("fast", "router", "deep", "full", "compare"):
        assert f'data-mode="{mode}"' in html
    for category in ("Router", "Computer", "Phone", "Possible CCTV camera", "Unknown device"):
        assert f'data-category="{category}"' in html
    for action in ("identify", "risk", "messages", "export-json", "export-csv", "auto-refresh", "theme"):
        assert f'data-action="{action}"' in html
    assert 'id="scan-mode"' in html
    assert 'value="router"' in html
    assert 'value="deep"' in html
    assert 'value="full"' in html
    assert "i have permission" in html
    assert "No scan run yet" in html
    assert served


def test_authorization_refusal_writes_nothing(tmp_path, capsys):
    code = main([
        "--network", "192.0.2.0/24", "--output", str(tmp_path / "reports"),
    ])
    assert code == 2
    assert "Authorization not confirmed" in capsys.readouterr().out
    assert not list((tmp_path / "reports").glob("scan-*"))
