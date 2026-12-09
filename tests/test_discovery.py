import socket
import struct

from absearch.discovery import (
    _encode_name,
    _parse_mdns_response,
    _parse_onvif_response,
    _netbios_decode,
    _netbios_encode,
    discover_hints,
)


def test_parse_mdns_response_extracts_address_and_service():
    ptr_data = _encode_name("Printer._http._tcp.local")
    a_data = socket.inet_aton("192.168.1.50")
    packet = struct.pack("!HHHHHH", 0x1234, 0x8400, 0, 2, 0, 0)
    packet += _encode_name("_http._tcp.local") + struct.pack("!HHIH", 12, 1, 120, len(ptr_data)) + ptr_data
    packet += _encode_name("Printer._http._tcp.local") + struct.pack("!HHIH", 1, 1, 120, 4) + a_data

    hints = _parse_mdns_response(packet)
    assert len(hints) == 1
    assert hints[0].ip == "192.168.1.50"
    assert hints[0].service == "_http._tcp.local"
    assert hints[0].name == "Printer._http._tcp.local"
    assert hints[0].source == "mdns"


ONVIF_XML = """<?xml version="1.0"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
 xmlns:a="http://www.w3.org/2005/08/addressing"
 xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery">
 <s:Header><a:Address>urn:uuid:anonymous</a:Address></s:Header>
 <s:Body><wsd:ProbeMatches><wsd:ProbeMatch>
  <a:Address>http://192.168.1.64/onvif/device_service</a:Address>
  <wsd:Types>tds:Device</wsd:Types>
  <wsd:FriendlyName>Front Door IPC</wsd:FriendlyName>
  <wsd:Manufacturer>Hikvision</wsd:Manufacturer>
 </wsd:ProbeMatch></wsd:ProbeMatches></s:Body>
</s:Envelope>"""


def test_parse_onvif_response_skips_anonymous_address():
    hint = _parse_onvif_response(ONVIF_XML)
    assert hint is not None
    assert hint.ip == "192.168.1.64"
    assert hint.name == "Front Door IPC"
    assert hint.service == "onvif"
    assert hint.details["vendor"] == "Hikvision"


def test_fetch_upnp_description_reads_local_xml_only():
    from absearch.discovery import fetch_upnp_description

    xml = b"""<root xmlns="urn:schemas-upnp-org:device-1-0"><device>
    <friendlyName>My Router</friendlyName><manufacturer>Huawei</manufacturer>
    <modelName>HG8245</modelName><modelNumber>1.0</modelNumber>
    <serialNumber>123</serialNumber></device></root>"""

    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class RealHandler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            self.send_response(200)
            self.send_header("Content-Type", "text/xml")
            self.send_header("Content-Length", str(len(xml)))
            self.end_headers()
            self.wfile.write(xml)

        def log_message(self, fmt: str, *args: object) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), RealHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        found = fetch_upnp_description(f"http://127.0.0.1:{port}/root.xml", "127.0.0.1", timeout=1)
        assert found["friendly_name"] == "My Router"
        assert found["manufacturer"] == "Huawei"
        assert found["model_name"] == "HG8245"
        assert found["model_number"] == "1.0"
        assert found["serial_number"] == "123"
        assert fetch_upnp_description("http://example.com/root.xml", "127.0.0.1") == {}
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_netbios_name_round_trip():
    encoded = _netbios_encode("DESKTOP-ABC")
    header = struct.pack("!HHHHHH", 0, 0, 1, 0, 0, 0)
    question = bytes([len(encoded)]) + encoded + b"\x00" + struct.pack("!HH", 0x21, 1)
    answer = bytes([len(encoded)]) + encoded + b"\x00"
    assert _netbios_decode(header + question + answer, 50) == "DESKTOP-ABC"


def test_discover_hints_deduplicates(monkeypatch):
    from absearch import discovery

    def fake(_timeout):
        return [discovery.DiscoveryHint("10.0.0.5", "Cam", "onvif", "onvif")]

    monkeypatch.setattr(discovery, "SOURCES", {"mdns": fake, "ssdp": fake, "onvif": fake})
    hints = discover_hints(timeout=0.1)
    assert len(hints) == 1
    assert hints[0].ip == "10.0.0.5"
