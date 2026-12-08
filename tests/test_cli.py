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


def test_authorization_refusal_writes_nothing(tmp_path, capsys):
    code = main([
        "--network", "192.0.2.0/24", "--output", str(tmp_path / "reports"),
    ])
    assert code == 2
    assert "Authorization not confirmed" in capsys.readouterr().out
    assert not list((tmp_path / "reports").glob("scan-*"))
