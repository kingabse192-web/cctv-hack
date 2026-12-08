from absearch.history import compare_reports, format_diff, load_baseline


def report(devices):
    return {"meta": {"generated_at": "2026-11-23T10:00:00+00:00"}, "devices": devices}


def device(ip, ports=(80,), category="Computer", hostname=""):
    return {
        "ip": ip,
        "hostname": hostname,
        "vendor": "Example",
        "category": category,
        "ports": [{"port": port, "service": "http"} for port in ports],
    }


def test_compare_reports_detects_changes():
    previous = report([
        device("192.0.2.10", ports=(80,), hostname="old"),
        device("192.0.2.20", ports=(22, 80)),
        device("192.0.2.30"),
    ])
    current = report([
        device("192.0.2.10", ports=(80, 443), hostname="new"),
        device("192.0.2.20", ports=(80,), category="Router"),
        device("192.0.2.40"),
    ])
    diff = compare_reports(previous, current)
    assert diff["summary"]["new"] == 1
    assert diff["summary"]["missing"] == 1
    assert diff["summary"]["changed"] == 2
    assert diff["new"][0]["ip"] == "192.0.2.40"
    assert diff["missing"][0]["ip"] == "192.0.2.30"
    changed = {item["ip"]: item for item in diff["changed"]}
    assert changed["192.0.2.10"]["added_ports"] == [443]
    assert changed["192.0.2.20"]["category_after"] == "Router"
    text = format_diff(diff)
    assert "1 new" in text and "+ 192.0.2.40" in text


def test_network_and_broadcast_pseudo_devices_are_ignored_in_diff():
    meta = {"network": "192.0.2.0/24"}
    previous = report([device("192.0.2.0"), device("192.0.2.255"), device("192.0.2.1")])
    previous["meta"].update(meta)
    current = report([device("192.0.2.1")])
    current["meta"].update(meta)
    diff = compare_reports(previous, current)
    assert diff["missing"] == []
    assert diff["new"] == []


def test_ip_change_and_new_risk_warnings():
    before = device("192.0.2.10", hostname="cam")
    before.update({"mac": "4C:BD:8F:AA:10:20", "risk": {"level": "Info", "score": 0, "findings": []}})
    after = device("192.0.2.77", hostname="cam")
    after.update({
        "mac": "4C:BD:8F:AA:10:20",
        "risk": {"level": "High", "score": 55, "findings": ["RTSP endpoint exposed on 554 (authentication not tested)"]},
    })
    diff = compare_reports(report([before]), report([after]))
    assert diff["ip_changes"][0]["ip_before"] == "192.0.2.10"
    assert diff["ip_changes"][0]["ip_after"] == "192.0.2.77"
    assert diff["ip_changes"][0]["identity"] == "mac:4c:bd:8f:aa:10:20"
    risk = diff["risk_changes"][0]
    assert risk["added_findings"] == ["RTSP endpoint exposed on 554 (authentication not tested)"]
    assert risk["level_before"] == "Info"
    assert risk["level_after"] == "High"
    assert diff["summary"]["new_risk_warnings"] == 1
    rendered = format_diff(diff)
    assert "IP 192.0.2.10 -> 192.0.2.77" in rendered
    assert "NEW RISK" in rendered


def test_load_baseline_rejects_non_reports(tmp_path):
    path = tmp_path / "bad.json"
    path.write_text('{"hello": "world"}', encoding="utf-8")
    try:
        load_baseline(path)
    except ValueError:
        return
    raise AssertionError("expected ValueError")
