from absearch.classify import CAMERA, COMPUTER, PHONE, ROUTER, UNKNOWN, classify_device
from tests.fixtures import SAMPLE_GATEWAY, sample_devices
from absearch.models import Device, PortInfo


def test_sample_devices_are_classified():
    devices = {device.ip: device for device in sample_devices()}
    assert devices["192.168.1.1"].category == ROUTER
    assert devices["192.168.1.1"].is_gateway is True
    assert devices["192.168.1.64"].category == CAMERA
    assert devices["192.168.1.65"].category == CAMERA
    assert devices["192.168.1.23"].category == PHONE
    assert devices["192.168.1.34"].category == COMPUTER
    assert devices["192.168.1.41"].category == COMPUTER
    assert devices["192.168.1.77"].category == UNKNOWN  # printer peripheral
    assert devices["192.168.1.90"].category == UNKNOWN


def test_requested_camera_vendors_are_real_oui_matches():
    from absearch.oui import OUILookup

    lookup = OUILookup()
    checks = {
        "Hikvision": "04:03:12:00:00:00",
        "Dahua": "08:ED:ED:00:00:00",
        "Axis": "00:40:8C:00:00:00",
        "Reolink": "EC:71:DB:00:00:00",
        "Amcrest": "00:65:1E:00:00:00",
        "Wyze": "2C:AA:8E:00:00:00",
    }
    for expected, mac in checks.items():
        vendor = lookup.lookup(mac)
        assert expected.lower() in vendor.lower()
        result = classify_device(Device(ip="10.0.0.8", vendor=vendor, mac=mac))
        assert result.category == CAMERA, (vendor, result.reasons)


def test_tapo_camera_hostname_is_recognised():
    result = classify_device(Device(ip="10.0.0.9", vendor="TP-Link", hostname="Tapo C200"))
    assert result.category == CAMERA


def test_http_title_can_drive_camera_classification():
    device = Device(
        ip="10.0.0.6",
        ports=[PortInfo(80, service="http", metadata={"http_title": "IPCamera Live View"})],
    )
    result = classify_device(device)
    assert result.category == CAMERA


def test_smb_only_device_is_not_left_unknown_but_type_is_not_overclaimed():
    result = classify_device(Device(ip="10.0.0.12", ports=[PortInfo(445, service="smb")]))
    assert result.category == COMPUTER
    assert result.confidence == 0.50
    assert any("specific device type not verified" in reason for reason in result.reasons)


def test_camera_port_alone_is_enough():
    device = Device(ip="10.0.0.5", vendor="", hostname="", ports=[PortInfo(554, service="rtsp")])
    result = classify_device(device)
    assert result.category == CAMERA
    assert result.confidence >= 0.75


def test_unknown_device_has_low_confidence_and_reason():
    device = Device(ip="10.0.0.9")
    result = classify_device(device)
    assert result.category == UNKNOWN
    assert result.reasons


def test_gateway_overrides_other_weak_signals():
    device = Device(
        ip="192.168.5.1",
        hostname="gateway",
        vendor="TP-Link",
        ports=[PortInfo(80, service="http")],
    )
    result = classify_device(device, gateway_ip="192.168.5.1")
    assert result.category == ROUTER
    assert device.is_gateway is True
