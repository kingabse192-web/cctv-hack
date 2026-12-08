"""End-to-end test of the live pipeline with all network I/O mocked."""

import json

from absearch import cli, net
from absearch.bluetooth import BluetoothDevice, BluetoothScan
from absearch.discovery import DiscoveryHint
from absearch.models import PortInfo
from absearch.net import HostRecord, Interface


def test_full_live_pipeline_with_mocked_io(tmp_path, monkeypatch):
    hosts = [
        HostRecord(ip="192.0.2.1", mac="50:C7:BF:12:34:56", vendor="TP-Link", hostname="gateway"),
        HostRecord(ip="192.0.2.64", mac="4C:BD:8F:AA:10:20", vendor="Hikvision", hostname="IPC-64"),
        HostRecord(ip="192.0.2.23", mac="F0:18:98:11:22:33", vendor="Apple", hostname="iPhone"),
    ]
    probed = {
        "192.0.2.1": [PortInfo(53, service="dns"), PortInfo(80, service="http")],
        "192.0.2.64": [PortInfo(80, service="http"), PortInfo(554, service="rtsp", banner="RTSP/1.0 200 OK")],
        "192.0.2.23": [PortInfo(62078, service="phone-sync")],
    }
    hints = [
        DiscoveryHint(
            ip="192.0.2.64", name="Front Door", service="onvif", source="onvif",
            details={"vendor": "Hikvision"},
        )
    ]
    bluetooth = BluetoothScan(devices=[BluetoothDevice("AA:BB:CC:00:11:22", "Buds", -60)], supported=True)
    interface = Interface(
        name="eth0", ip="192.0.2.10", netmask="255.255.255.0",
        cidr="192.0.2.0/24", is_up=True, gateway="192.0.2.1",
    )

    monkeypatch.setattr(net, "gateway_for_network", lambda *a, **k: "192.0.2.1")
    monkeypatch.setattr(cli, "discover_hosts", lambda *a, **k: hosts)
    monkeypatch.setattr(cli, "probe_ports", lambda *a, **k: probed)
    monkeypatch.setattr(cli, "scan_bluetooth", lambda *a, **k: bluetooth)
    monkeypatch.setattr(cli, "discover_hints", lambda *a, **k: hints)
    monkeypatch.setattr(cli, "detect_interfaces", lambda *a, **k: [interface])

    out = tmp_path / "reports"
    code = cli.main([
        "--network", "192.0.2.0/24", "--yes", "--deep", "--no-open",
        "--no-color", "--quiet", "--output", str(out),
    ])
    assert code == 0

    paths = list(out.glob("scan-*/report.json"))
    assert len(paths) == 1
    report = json.loads(paths[0].read_text(encoding="utf-8"))

    assert report["summary"]["total"] == 3
    assert report["summary"]["cameras"] == 1
    assert report["summary"]["routers"] == 1
    assert report["summary"]["phones"] == 1
    assert report["summary"]["bluetooth_devices"] == 1
    assert report["meta"]["options"]["deep"] is True
    assert report["safety"]["credential_attempts"] == 0

    by_ip = {device["ip"]: device for device in report["devices"]}
    assert by_ip["192.0.2.64"]["category"] == "Possible CCTV camera"
    assert any("onvif" in hint for hint in by_ip["192.0.2.64"]["hints"])
    assert by_ip["192.0.2.64"]["risk"]["level"] in {"High", "Critical", "Medium"}
    assert by_ip["192.0.2.1"]["is_gateway"] is True
    assert (paths[0].parent / "index.html").exists()
    assert (paths[0].parent / "devices.csv").exists()


def test_advanced_discovery_adds_new_ip_and_probes_it(monkeypatch):
    from types import SimpleNamespace
    from absearch.credentials import CredentialStore
    from absearch.discovery import DiscoveryHint

    probed_hosts = []

    def fake_probe(hosts, *a, **k):
        probed_hosts.extend(hosts)
        return {host: [PortInfo(554, service="rtsp")] for host in hosts}

    monkeypatch.setattr(cli, "discover_hosts", lambda *a, **k: [])
    monkeypatch.setattr(cli, "probe_ports", fake_probe)
    monkeypatch.setattr(cli, "discover_hints", lambda *a, **k: [DiscoveryHint(
        ip="192.168.1.64", name="Front Cam", service="onvif", source="onvif",
        details={"vendor": "Hikvision"},
    )])
    args = SimpleNamespace(
        deep=True, discovery_timeout=0.1, timeout=0.1, services=True,
        workers=4, no_ports=False, full_ports=False, fast=False, ports="554",
        camera_ports=False, quiet=True,
    )
    devices = cli._collect_devices(
        args, __import__("absearch.net", fromlist=["parse_network"]).parse_network("192.168.1.0/24"),
        "192.168.1.1", CredentialStore(),
    )
    assert probed_hosts == ["192.168.1.64"]
    assert len(devices) == 1
    assert devices[0].ip == "192.168.1.64"
    assert devices[0].category == "Possible CCTV camera"
    assert devices[0].hints


def test_baseline_diff_with_mocked_io(tmp_path, monkeypatch):
    from absearch.bluetooth import BluetoothScan
    from absearch.report import build_report
    from tests.fixtures import sample_bluetooth, sample_devices

    baseline = build_report(
        network="192.168.1.0/24",
        devices=sample_devices(),
        bluetooth=BluetoothScan(devices=sample_bluetooth(), supported=True),
    )
    baseline["devices"] = [d for d in baseline["devices"] if d["ip"] != "192.168.1.90"]
    baseline_path = tmp_path / "baseline.json"
    baseline_path.write_text(json.dumps(baseline), encoding="utf-8")

    hosts = [
        HostRecord(ip="192.168.1.1", hostname="router", vendor="TP-Link"),
        HostRecord(ip="192.168.1.90", hostname="new-device"),
    ]
    monkeypatch.setattr(net, "gateway_for_network", lambda *a, **k: "192.168.1.1")
    monkeypatch.setattr(cli, "discover_hosts", lambda *a, **k: hosts)
    monkeypatch.setattr(cli, "probe_ports", lambda *a, **k: {})
    monkeypatch.setattr(cli, "scan_bluetooth", lambda *a, **k: BluetoothScan(supported=False))
    monkeypatch.setattr(cli, "discover_hints", lambda *a, **k: [])
    monkeypatch.setattr(cli, "detect_interfaces", lambda *a, **k: [Interface(
        name="eth0", ip="192.168.1.10", netmask="255.255.255.0",
        cidr="192.168.1.0/24", is_up=True, gateway="192.168.1.1",
    )])

    out = tmp_path / "reports"
    code = cli.main([
        "--network", "192.168.1.0/24", "--yes", "--no-open", "--no-color",
        "--quiet", "--baseline", str(baseline_path), "--output", str(out),
    ])
    assert code == 0
    report = json.loads(next(out.glob("scan-*/report.json")).read_text())
    assert report["diff"]["summary"]["new"] == 1
    assert report["diff"]["new"][0]["ip"] == "192.168.1.90"
