"""Bluetooth scan checks. No real adapter or external device is required."""

import asyncio
import sys
import types

from absearch.bluetooth import BluetoothScan, bleak_available, scan_bluetooth


def test_scan_bluetooth_degrades_gracefully_without_bleak(monkeypatch):
    monkeypatch.setitem(sys.modules, "bleak", None)
    result = scan_bluetooth(0.1)
    assert result.devices == []
    assert result.error


def test_scan_bluetooth_reads_advertisements_with_fake_backend(monkeypatch):
    class FakeAdvertisement:
        rssi = -61
        manufacturer_data = {0x004C: b"Test\x00"}
        service_uuids = ["0000180f-0000-1000-8000-00805f9b34fb"]

    class FakeDevice:
        name = "BLE Test Device"
        address = "AA:BB:CC:DD:EE:FF"

    class FakeScanner:
        def __init__(self):
            self.discovered_devices_and_advertisement_data = {}

        async def start(self):
            self.discovered_devices_and_advertisement_data["AA:BB:CC:DD:EE:FF"] = (
                FakeDevice(), FakeAdvertisement()
            )

        async def stop(self):
            pass

    fake_bleak = types.ModuleType("bleak")
    fake_bleak.BleakScanner = FakeScanner
    monkeypatch.setitem(sys.modules, "bleak", fake_bleak)
    assert bleak_available() is True
    result = scan_bluetooth(0.1)
    assert isinstance(result, BluetoothScan)
    assert result.supported is True
    assert result.error == ""
    assert len(result.devices) == 1
    device = result.devices[0]
    assert device.address == "AA:BB:CC:DD:EE:FF"
    assert device.name == "BLE Test Device"
    assert device.rssi == -61
    assert device.services == ["0000180f-0000-1000-8000-00805f9b34fb"]
    assert device.to_dict()["name"] == "BLE Test Device"


def test_discover_handles_scanner_errors(monkeypatch):
    class BrokenScanner:
        async def start(self):
            raise RuntimeError("adapter unavailable")

        async def stop(self):
            pass

    fake_bleak = types.ModuleType("bleak")
    fake_bleak.BleakScanner = BrokenScanner
    monkeypatch.setitem(sys.modules, "bleak", fake_bleak)
    result = scan_bluetooth(0.1)
    assert result.supported is True
    assert "adapter unavailable" in result.error
    assert result.devices == []
