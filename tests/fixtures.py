"""Test-only sample devices. These are fixtures, not shipped product data."""

from absearch.bluetooth import BluetoothDevice
from absearch.classify import apply_classification
from absearch.models import Device, PortInfo
from absearch.services import rtsp_urls, web_urls

SAMPLE_NETWORK = "192.168.1.0/24"
SAMPLE_GATEWAY = "192.168.1.1"


def _port(port: int, service: str = "", banner: str = "", metadata: dict | None = None) -> PortInfo:
    return PortInfo(port=port, service=service, state="open", banner=banner, metadata=metadata or {})


def sample_devices() -> list[Device]:
    devices = [
        Device(
            ip="192.168.1.1", mac="50:C7:BF:12:34:56", vendor="TP-Link",
            hostname="archer-ax55",
            ports=[_port(53, "dns"), _port(80, "http", "HTTP/1.1 200 OK Server: Archer AX55"),
                   _port(443, "https", metadata={"cert_cn": "router.local"}), _port(1900, "ssdp")],
            hints=["ssdp → upnp:rootdevice → TP-Link Archer AX55"],
        ),
        Device(
            ip="192.168.1.64", mac="4C:BD:8F:AA:10:20", vendor="Hikvision", hostname="IPC-64",
            ports=[_port(80, "http", "HTTP/1.1 200 OK Server: webs"), _port(554, "rtsp", "RTSP/1.0 200 OK"),
                   _port(8000, "camera-sdk"), _port(8899, "camera-web")],
            hints=["onvif → IPC-64 (vendor=Hikvision)"],
        ),
        Device(
            ip="192.168.1.65", mac="EC:71:DB:0A:0B:0C", vendor="Reolink", hostname="Reolink-E1",
            ports=[_port(80, "http", "HTTP/1.1 200 OK Server: Reolink"), _port(554, "rtsp", "RTSP/1.0 200 OK"),
                   _port(9000, "http-alt")],
            hints=["mdns → _onvif._tcp.local → Reolink-E1"],
        ),
        Device(
            ip="192.168.1.23", mac="F0:18:98:11:22:33", vendor="Apple", hostname="iPhone",
            ports=[_port(62078, "phone-sync")], hints=["mdns → _airplay._tcp.local → iPhone"],
        ),
        Device(
            ip="192.168.1.34", mac="A4:83:E7:44:55:66", vendor="Apple", hostname="macbook-pro",
            ports=[_port(22, "ssh", "SSH-2.0-OpenSSH_9.8"), _port(445, "smb"), _port(5000, "upnp")],
        ),
        Device(
            ip="192.168.1.41", mac="B8:2A:72:77:88:99", vendor="Dell", hostname="DESKTOP-7F2A",
            ports=[_port(445, "smb"), _port(3389, "rdp")],
        ),
        Device(
            ip="192.168.1.77", mac="9C:B6:54:AB:CD:EF", vendor="HP", hostname="HP-LaserJet",
            ports=[_port(80, "http"), _port(631, "ipp")],
        ),
        Device(ip="192.168.1.90", mac="DA:A1:19:00:00:90", ports=[_port(8080, "http-alt")]),
    ]
    for device in devices:
        apply_classification(device, gateway_ip=SAMPLE_GATEWAY)
        device.web = web_urls(device.ip, device.ports)
        device.rtsp = rtsp_urls(device.ip, device.ports)
    return devices


def sample_bluetooth() -> list[BluetoothDevice]:
    return [
        BluetoothDevice("D4:36:39:00:11:22", "Galaxy Buds3", -58, "Samsung Electronics"),
        BluetoothDevice("F8:4D:89:33:44:55", "Tile Mate", -74, "Tile, Inc."),
    ]
