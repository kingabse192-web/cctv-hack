"""Command-line interface for AB Search."""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import sys
import time
import webbrowser
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from . import __version__
from .banner import _ascii_fallback, print_banner
from .bluetooth import BluetoothScan, scan_bluetooth
from .classify import apply_classification, category_slug
from .credentials import load_credential_store
from .discovery import discover_hints, fetch_upnp_description, hints_by_ip
from .history import compare_reports, format_diff, load_baseline
from .models import Device
from .net import (
    arp_table,
    choose_interface,
    detect_interfaces,
    discover_hosts,
    netbios_names,
    network_hosts,
    parse_network,
    reverse_dns,
)
from .oui import clean_vendor, lookup_vendor
from .report import (
    build_report,
    load_report,
    print_report_paths,
    report_path,
    write_reports,
)
from .services import (
    CAMERA_PORTS,
    COMMON_PORTS,
    probe_ports,
    rtsp_urls,
    split_ports,
    web_urls,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="absearch",
        description=(
            "Inventory devices on a local Wi-Fi/Ethernet network, identify "
            "possible CCTV cameras, and generate an offline dashboard. "
            "Authorized networks only."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "examples:\n"
            "  absearch --yes                 # scan detected LAN without prompts\n"
            "  absearch --yes --web           # real scan + dashboard in browser\n"
            "  absearch --network 192.168.1.0/24 --services --open\n"
            "  absearch --deep --camera-ports --yes     # ONVIF/mDNS + TLS evidence\n"
            "  absearch --baseline reports/old/report.json --yes\n"
            "  absearch --watch 60 --yes --quiet        # rescan every 60 seconds\n"
        ),
    )
    parser.add_argument("--version", action="version", version=f"AB Search {__version__}")
    parser.add_argument("--fast", action="store_true",
                        help="faster real scan: shorter timeouts, essential ports, no Bluetooth")
    parser.add_argument("--router", action="store_true",
                        help="scan only the default gateway/router; open its page + show credentials for MANUAL login")
    parser.add_argument("--network", metavar="CIDR", help="IPv4 network to scan (default: detect)")
    parser.add_argument("--local-subnet", action="store_true",
                        help="scan the /24 containing the detected interface IP (safer for large DHCP scopes)")
    parser.add_argument("--interface", metavar="NAME", help="network interface to use")
    parser.add_argument("--ports", metavar="LIST", help="TCP ports: 22,80,8000-8010")
    parser.add_argument("--full-ports", action="store_true",
                        help="scan the full 1-65535 TCP range (slow; use with care)")
    parser.add_argument("--camera-ports", action="store_true", help="include common CCTV ports")
    parser.add_argument("--no-ports", action="store_true", help="skip TCP port checks")
    service_group = parser.add_mutually_exclusive_group()
    service_group.add_argument("--services", dest="services", action="store_true", default=True,
                               help="grab safe service banners (default)")
    service_group.add_argument("--no-services", dest="services", action="store_false",
                               help="only check whether ports are open")
    parser.add_argument("--timeout", type=float, default=0.7, metavar="SEC",
                        help="per-connection timeout (default: 0.7)")
    parser.add_argument("--workers", type=int, default=48, help="concurrent port checks (default: 48)")
    bt_group = parser.add_mutually_exclusive_group()
    bt_group.add_argument("--bluetooth", dest="bluetooth", action="store_true", default=True,
                          help="scan BLE advertisements (default)")
    bt_group.add_argument("--no-bluetooth", dest="bluetooth", action="store_false",
                          help="skip Bluetooth discovery")
    parser.add_argument("--bt-timeout", type=float, default=6.0, metavar="SEC",
                        help="Bluetooth scan duration (default: 6)")
    parser.add_argument("--deep", action="store_true",
                        help="advanced discovery (mDNS/SSDP/ONVIF) + TLS certificate evidence")
    parser.add_argument("--discovery-timeout", type=float, default=2.5, metavar="SEC",
                        help="duration of each advanced discovery probe (default: 2.5)")
    parser.add_argument("--baseline", metavar="FILE",
                        help="compare this scan against a previous report.json")
    parser.add_argument("--watch", type=float, default=0.0, metavar="SEC",
                        help="repeat the scan every SEC seconds (0 = single scan)")
    parser.add_argument("--output", default="inventory_reports", metavar="DIR",
                        help="base report directory (default: ./inventory_reports)")
    parser.add_argument("--format", default="json,csv,html", metavar="LIST",
                        help="report formats: json,csv,html (default: all)")
    parser.add_argument("--web", action="store_true", help="serve the dashboard on localhost")
    parser.add_argument("--web-home", action="store_true",
                        help="open a ready dashboard without scanning; choose scans inside the web UI")
    parser.add_argument("--listen-messages", action="store_true",
                        help="listen for AB Search LAN messages on UDP; no device control")
    parser.add_argument("--listen-messages-port", type=int, default=8766,
                        help="LAN message listener UDP port (default: 8766)")
    parser.add_argument("--autoscan", action="store_true",
                        help="with --web-home, start a real Fast scan before/while opening the UI")
    parser.add_argument("--web-lan", action="store_true",
                        help="serve scan read-only dashboard to LAN; rescan stays localhost-only; messages available")
    parser.add_argument("--web-port", type=int, default=8765, help="dashboard port (default: 8765)")
    parser.add_argument("--no-open", action="store_true", help="do not open a browser or management page")
    parser.add_argument("--open", dest="open_page", action="store_true",
                        help="interactively open a device management page")
    parser.add_argument("--yes", action="store_true", help="confirm authorization without a prompt")
    parser.add_argument("--allow-public", action="store_true", help="allow a non-private network (use with care)")
    parser.add_argument("--allow-external", action="store_true",
                        help="allow a network that does not overlap any local interface (not recommended)")
    parser.add_argument("--allow-large", action="store_true", help="allow networks with more than 1024 hosts")
    parser.add_argument("--max-hosts", type=int, default=1024, help="refuse larger networks (default: 1024)")
    parser.add_argument("--credentials", action="append", default=[], metavar="FILE",
                        help="additional credential reference file (repeatable)")
    parser.add_argument("--no-color", action="store_true", help="disable coloured output")
    parser.add_argument("--quiet", action="store_true", help="print only the report paths")
    return parser


def _console(no_color: bool = False):
    try:
        from rich.console import Console

        return Console(no_color=no_color, highlight=False, soft_wrap=False)
    except Exception:  # pragma: no cover - rich is optional
        return None


def _say(text: str, console=None, style: str = "") -> None:
    if console is not None:
        try:
            console.print(text, style=style or None)
        except UnicodeEncodeError:
            console.print(_ascii_fallback(text), style=style or None)
    else:
        try:
            print(text)
        except UnicodeEncodeError:
            print(_ascii_fallback(text))


def require_authorization(assume_yes: bool, console=None) -> bool:
    _say(
        "Authorized use only: scan networks and devices you own or are "
        "explicitly permitted to test.",
        console,
        "bold red",
    )
    if assume_yes or os.environ.get("AUTHORIZED", "").strip() == "1":
        return True
    try:
        answer = input("Type 'i am authorized to scan' to continue: ").strip().lower()
    except (EOFError, OSError):
        return False
    return answer in {"i am authorized to scan", "i authorize"}


def _select_network(args, console=None):
    router_mode = getattr(args, "router", False)
    if args.network:
        network = parse_network(args.network)
        gateway = ""
        if not args.allow_external:
            local_networks = [
                parse_network(interface.cidr) for interface in detect_interfaces()
            ]
            if local_networks and not any(
                network.overlaps(local) for local in local_networks
            ):
                raise ValueError(
                    f"Network {network} does not overlap any local interface. "
                    "Only scan your own local subnet; pass --allow-external only "
                    "for an explicitly authorized external range."
                )
    else:
        interfaces = detect_interfaces()
        if not interfaces and not args.interface:
            raise ValueError(
                "No local network detected. Use --network 192.168.1.0/24 or "
                "install psutil and connect to Wi-Fi/Ethernet."
            )
        if interfaces and not args.quiet:
            _say("Detected local networks:", console, "bold")
            for interface in interfaces:
                marker = "*" if interface.gateway else " "
                _say(f"  {marker} {interface.display}", console)
        interface = choose_interface(interfaces, args.interface or "")
        network = parse_network(
            f"{interface.ip}/24" if args.local_subnet and not router_mode else interface.cidr
        )
        gateway = interface.gateway

    from .net import gateway_for_network

    if not gateway:
        gateway = gateway_for_network(network)
    host_count = len(network_hosts(network))
    if not router_mode and host_count > args.max_hosts and not args.allow_large:
        raise ValueError(
            f"Network {network} has {host_count} usable addresses, above the "
            f"--max-hosts limit of {args.max_hosts}. Narrow it to a smaller "
            "subnet or pass --allow-large if you are authorized."
        )
    if not args.allow_public and not network.is_private:
        raise ValueError(
            f"Network {network} is not private. Pass --allow-public only if "
            "you are explicitly authorized to scan it."
        )
    return network, gateway


FAST_PORTS = {
    22, 23, 80, 443, 445, 554, 3389, 3702, 8000, 8080, 8443, 8554, 8899, 34567, 37777, 62078,
}


def _selected_ports(args) -> list[int]:
    if args.no_ports:
        return []
    if args.full_ports:
        return list(range(1, 65536))
    if args.ports:
        ports = set(split_ports(args.ports))
    elif args.fast:
        ports = set(FAST_PORTS)
    else:
        ports = set(COMMON_PORTS)
    if args.camera_ports:
        ports.update(CAMERA_PORTS)
    return sorted(ports)


def _collect_devices(args, network, gateway, store, console=None) -> list[Device]:
    router_mode = getattr(args, "router", False)
    if router_mode and gateway:
        # Do not sweep the whole subnet.  Probe only the real default gateway.
        devices_by_ip = {
            gateway: Device(
                ip=gateway,
                notes=["default gateway address"],
                is_gateway=True,
            )
        }
    else:
        hosts = discover_hosts(
            network,
            timeout=10 if args.fast else max(30, args.timeout * 40),
            resolve_names=True,
            fast=args.fast,
        )
        devices_by_ip = {
            host.ip: Device(
                ip=host.ip,
                mac=host.mac,
                vendor=clean_vendor(host.vendor),
                hostname=host.hostname,
                notes=list(host.notes),
            )
            for host in hosts
        }

    grouped_hints: dict[str, list] = {}
    if args.deep:
        if not args.quiet:
            _say(
                "Running advanced discovery (mDNS, SSDP, ONVIF, NetBIOS)...",
                console,
                "dim",
            )
        grouped_hints = hints_by_ip(discover_hints(timeout=args.discovery_timeout))
        # Service-discovery responders can reveal devices that nmap/ARP/ping
        # missed.  Add them before port probing, but stay inside the target.
        for ip, hints in grouped_hints.items():
            if router_mode or ip in devices_by_ip or not hints:
                continue
            try:
                if ipaddress.ip_address(ip) not in network:
                    continue
            except ValueError:
                continue
            first = hints[0]
            devices_by_ip[ip] = Device(
                ip=ip,
                vendor=clean_vendor(first.details.get("vendor", "")),
                hostname=first.name,
                notes=["discovered by advanced service discovery"],
            )

    devices = sorted(devices_by_ip.values(), key=lambda device: ipaddress.ip_address(device.ip))
    ports = _selected_ports(args)
    probed: dict[str, list] = {device.ip: [] for device in devices}
    if devices and ports:
        if not args.quiet:
            _say(
                f"Checking {len(ports)} TCP ports on {len(devices)} device(s)...",
                console,
                "dim",
            )
        probed = probe_ports(
            [device.ip for device in devices],
            ports,
            timeout=min(args.timeout, 0.45) if args.fast else args.timeout,
            grab_banners=args.services,
            workers=max(args.workers, 96) if args.fast else args.workers,
            deep=args.deep,
        )

    if getattr(args, "deep", False) and not router_mode:
        smb_candidates = [
            device
            for device in devices
            if any(info.port in {139, 445} for info in probed.get(device.ip, []))
            and (not device.hostname or not device.mac)
        ]
        if smb_candidates:
            pool = ThreadPoolExecutor(max_workers=min(8, len(smb_candidates)))
            futures = {
                pool.submit(netbios_names, device.ip, max(12.0, args.discovery_timeout)): device
                for device in smb_candidates
            }
            try:
                for future in as_completed(futures, timeout=30):
                    device = futures[future]
                    try:
                        extra = future.result()
                    except Exception:
                        extra = {}
                    names = extra.get("names", []) if isinstance(extra, dict) else []
                    if names:
                        device.details["netbios.names"] = ", ".join(str(name) for name in names)
                    if names and not device.hostname:
                        device.hostname = str(names[0])
                        device.notes.append("real NetBIOS name from nbtstat/nmblookup")
                    extra_mac = str(extra.get("mac", "")) if isinstance(extra, dict) else ""
                    if extra_mac:
                        device.details["netbios.mac"] = extra_mac
                    if extra_mac and not device.mac:
                        device.mac = extra_mac
                    if device.mac and not device.vendor:
                        device.vendor = clean_vendor(lookup_vendor(device.mac))
            except Exception:
                pass  # name service is optional; never invent identity
            finally:
                pool.shutdown(wait=False, cancel_futures=True)

    for device in devices:
        info = probed.get(device.ip, [])
        device.ports = info
        device.web = web_urls(device.ip, info)
        device.rtsp = rtsp_urls(device.ip, info)
        for hint in grouped_hints.get(device.ip, []):
            device.hints.append(hint.to_text())
            if not device.hostname and hint.name:
                device.hostname = hint.name
            if not device.vendor and hint.details.get("vendor"):
                device.vendor = clean_vendor(hint.details["vendor"])
            source = hint.source or hint.service or "discovery"
            if hint.name:
                device.details[f"{source}.name"] = hint.name
            if hint.service:
                device.details[f"{source}.service"] = hint.service
            for key, value in (hint.details or {}).items():
                if value not in ("", None, [], {}):
                    device.details[f"{source}.{key}"] = value
            if hint.source == "ssdp":
                location = (hint.details or {}).get("location", "")
                upnp = fetch_upnp_description(location, device.ip, timeout=1.5)
                for key, value in upnp.items():
                    device.details[f"upnp.{key}"] = value
                if not device.hostname and upnp.get("friendly_name"):
                    device.hostname = upnp["friendly_name"]
                if not device.vendor and upnp.get("manufacturer"):
                    device.vendor = clean_vendor(upnp["manufacturer"])
        if router_mode and gateway and device.ip == gateway:
            arp_record = arp_table().get(gateway)
            if arp_record:
                if not device.mac:
                    device.mac = arp_record.mac
                if not device.vendor and arp_record.vendor:
                    device.vendor = clean_vendor(arp_record.vendor)
            if not device.hostname:
                device.hostname = reverse_dns(gateway)
        apply_classification(device, gateway_ip=gateway)
        store.for_device(device)
    return devices


def _print_devices(devices: list[Device], console=None) -> None:
    if not devices:
        _say("No devices were discovered on this network.", console, "yellow")
        return
    if console is not None:
        try:
            from rich.table import Table

            table = Table(title="Discovered devices", show_lines=False, header_style="bold")
            table.add_column("Category", style="bold")
            table.add_column("IP", style="cyan", no_wrap=True)
            table.add_column("Hostname", style="white")
            table.add_column("Vendor", style="magenta")
            table.add_column("MAC", style="cyan")
            table.add_column("Ports", style="green")
            table.add_column("Links")
            styles = {
                "camera": "bold red", "router": "bold blue",
                "computer": "bold green", "phone": "bold magenta",
                "unknown": "dim",
            }
            short_category = {
                "camera": "CCTV", "router": "Router", "computer": "Computer",
                "phone": "Phone", "unknown": "Unknown",
            }
            for device in devices:
                links = []
                if device.web:
                    links.append("web")
                if device.rtsp:
                    links.append("rtsp")
                table.add_row(
                    short_category.get(category_slug(device.category), device.category),
                    device.ip,
                    device.hostname or "-",
                    device.vendor or "-",
                    device.mac or "-",
                    device.port_summary,
                    ", ".join(links) or "-",
                    style=styles.get(category_slug(device.category)),
                )
            console.print(table)
            return
        except Exception:  # pragma: no cover
            pass

    header = f"{'CATEGORY':<22} {'IP':<16} {'HOSTNAME':<24} {'VENDOR':<20} PORTS"
    _say(header)
    _say("-" * len(header))
    for device in devices:
        _say(
            f"{device.category:<22} {device.ip:<16} {(device.hostname or '-'):<24} "
            f"{(device.vendor or '-'):<20} {device.port_summary}"
        )


def _show_credential_reference(device: Device, store, console=None) -> None:
    reference = store.for_device(device)
    _say(f"\nDefault credential reference for {device.ip} ({reference.vendor}):", console, "bold yellow")
    for pair in reference.pairs:
        password = pair.display_password
        _say(f"  {pair.username:<18} {password}", console)
    _say("Manual login only - AB Search never sends credentials.", console, "dim")


def _find_router(devices: list[Device], gateway: str = "") -> Device | None:
    for device in devices:
        if device.is_gateway or (gateway and device.ip == gateway):
            return device
    for device in devices:
        if device.category == "Router":
            return device
    return None


def open_router_management(
    router: Device,
    store,
    console=None,
    permission_confirmed: bool | None = None,
) -> None:
    """Open router login page; credentials remain for MANUAL entry only."""

    if permission_confirmed is None:
        try:
            answer = input("Type 'i have permission' to open router login help: ").strip().lower()
        except (EOFError, OSError):
            answer = ""
        permission_confirmed = answer == "i have permission"
    if not permission_confirmed:
        _say("Router login help not opened - type 'i have permission'.", console, "yellow")
        return

    _say(f"\nRouter/gateway: {router.ip}", console, "bold")
    if router.vendor:
        _say(f"Manufacturer: {router.vendor}", console)
    if router.hostname:
        _say(f"Hostname: {router.hostname}", console)
    _show_credential_reference(router, store, console)
    _say(
        "No password was sent, tested, or entered automatically. "
        "You must log in manually in your browser.",
        console,
        "bold yellow",
    )
    if not router.web:
        _say("No HTTP/HTTPS management page was detected. Try opening http://<router-ip>/ manually.", console, "yellow")
        return
    url = router.web[0]
    if not url.startswith(("http://", "https://")):
        _say("Refusing to open a non-web URL.", console, "red")
        return
    _say(f"Opening official/management page: {url}", console, "green")
    try:
        webbrowser.open(url)
    except Exception:
        _say("Could not open a browser; copy the URL above instead.", console, "yellow")


def open_management_page(devices: list[Device], store, console=None) -> None:
    choices = [(device, url) for device in devices for url in device.web]
    if not choices:
        _say("No HTTP/HTTPS management pages were detected.", console, "yellow")
        return
    _say("\nDevices with a management page:", console, "bold")
    for index, (device, url) in enumerate(choices, 1):
        _say(f"  {index}. {device.ip}  {device.hostname or device.vendor or ''}  {url}", console)
    try:
        answer = input("Choose a number (or press Enter to cancel): ").strip()
    except (EOFError, OSError):
        return
    if not answer:
        return
    try:
        device, url = choices[int(answer) - 1]
    except (ValueError, IndexError):
        _say("Invalid choice.", console, "red")
        return
    _show_credential_reference(device, store, console)
    _say(f"Opening {url} - log in manually.", console, "green")
    try:
        webbrowser.open(url)
    except Exception:
        _say("Could not open a browser; copy the URL above instead.", console, "yellow")


def _start_web_home(args, console=None) -> int:
    """Open a ready (empty, honest) dashboard; do not scan until UI asks."""

    base = Path(args.output).expanduser()
    current = base / "current"
    current.mkdir(parents=True, exist_ok=True)

    network = ""
    gateway = ""
    try:
        detected_network, detected_gateway = _select_network(args, console=None)
        network = str(detected_network)
        gateway = detected_gateway or ""
    except ValueError as exc:
        if not args.quiet:
            _say(f"Network detection note: {exc}", console, "yellow")

    extra_paths = [Path(path).expanduser() for path in args.credentials]
    base_dir = Path(__file__).resolve().parent.parent
    store = load_credential_store(base_dir=base_dir, extra_paths=extra_paths)

    report = build_report(
        network=network,
        interface=args.interface or "",
        gateway=gateway,
        devices=[],
        bluetooth=BluetoothScan(supported=False, error="not scanned yet"),
        credential_store=store,
        authorization="awaiting permission in dashboard",
        mode="live",
        options={
            "scan_state": "ready",
            "fast": True,
            "deep": False,
            "router": False,
            "ports_scanned": [],
        },
    )
    report["meta"]["scan_state"] = "ready"
    report["meta"]["notice"] = "No scan has run. Choose a scan mode and press Run scan."
    report["diff"] = None

    write_reports(report, current, formats=("json", "csv", "html"))

    ports = _selected_ports(args)
    config = {
        "network": network,
        "gateway": gateway,
        "interface": args.interface or "",
        "full_ports": args.full_ports,
        "fast": args.fast,
        "router": False,
        "ports": ports,
        "camera_ports": args.camera_ports,
        "services": args.services,
        "no_ports": args.no_ports,
        "deep": args.deep,
        "discovery_timeout": args.discovery_timeout,
        "bluetooth": args.bluetooth and not args.fast,
        "bt_timeout": args.bt_timeout,
        "timeout": args.timeout,
        "workers": args.workers,
        "credentials": args.credentials,
        "output": str(base),
        "formats": ["json", "csv", "html"],
    }
    (current / "scan-config.json").write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")

    from .web import _run_rescan, serve_report

    if getattr(args, "autoscan", False):
        if not args.quiet:
            _say("Starting a real Fast scan; devices will be identified by type...", console, "green")
        _run_rescan(config, current, {"mode": "fast"})

    serve_report(
        current,
        host="0.0.0.0" if args.web_lan else "127.0.0.1",
        port=args.web_port,
        open_browser=not args.no_open,
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    console = _console(args.no_color)
    if not args.quiet:
        print_banner(console=console, color=not args.no_color)

    if args.listen_messages:
        from .web import _listen_network_messages

        if not 1 <= args.listen_messages_port <= 65535:
            _say("Invalid LAN message listener port.", console, "red")
            return 2
        _listen_network_messages(port=args.listen_messages_port)
        return 0

    if args.web_home:
        return _start_web_home(args, console)

    if not require_authorization(args.yes, console):
        _say("Authorization not confirmed. Nothing was scanned.", console, "red")
        return 2

    base_dir = Path(__file__).resolve().parent.parent
    extra_paths = [Path(path).expanduser() for path in args.credentials]
    store = load_credential_store(base_dir=base_dir, extra_paths=extra_paths)

    formats = tuple(
        item.strip().lower()
        for item in args.format.split(",")
        if item.strip() in {"json", "csv", "html"}
    ) or ("json", "csv", "html")

    baseline = None
    if args.baseline:
        try:
            baseline = load_baseline(Path(args.baseline).expanduser())
        except (OSError, ValueError) as exc:
            _say(f"Error: could not load baseline: {exc}", console, "red")
            return 2

    authorization = "confirmed by operator" if args.yes else "confirmed interactively"
    options = {
        "ports_scanned": _selected_ports(args),
        "service_banners": args.services and not args.no_ports,
        "bluetooth": args.bluetooth and not args.fast,
        "fast": args.fast,
        "router": args.router,
        "bluetooth_timeout": args.bt_timeout,
        "deep": args.deep,
        "discovery_timeout": args.discovery_timeout if args.deep else 0,
        "baseline": str(args.baseline) if args.baseline else "",
        "watch_interval": args.watch,
    }
    serve_web = (args.web or args.web_lan) and args.watch <= 0
    if (args.web or args.web_lan) and not serve_web:
        _say("Note: web serving is ignored in --watch mode; run a single scan for the dashboard.", console, "yellow")

    def emit(devices, bluetooth, network, gateway, interface_name, previous):
        report = build_report(
            network=str(network),
            interface=interface_name,
            gateway=gateway or "",
            devices=devices,
            bluetooth=bluetooth,
            credential_store=store,
            authorization=authorization,
            mode="live",
            options=options,
        )
        diff = None
        if previous is not None:
            diff = compare_reports(previous, report)
            report["diff"] = diff

        base = Path(args.output).expanduser()
        output_dir = report_path(base)
        paths = write_reports(report, output_dir, formats=formats)

        # Stable directory for the live web dashboard + rescan API.
        current = base / "current"
        write_reports(report, current, formats=formats)
        config = {
            "network": str(network),
            "gateway": gateway or "",
            "interface": interface_name,
            "full_ports": args.full_ports,
            "fast": args.fast,
            "router": args.router,
            "ports": [] if args.full_ports else _selected_ports(args),
            "camera_ports": args.camera_ports,
            "services": args.services,
            "no_ports": args.no_ports,
            "deep": args.deep,
            "discovery_timeout": args.discovery_timeout,
            "bluetooth": args.bluetooth and not args.fast,
            "bt_timeout": args.bt_timeout,
            "timeout": args.timeout,
            "workers": args.workers,
            "credentials": args.credentials,
            "output": str(base),
            "formats": list(formats),
        }
        (current / "scan-config.json").write_text(
            json.dumps(config, indent=2) + "\n", encoding="utf-8"
        )
        (base / "latest.json").write_text(
            json.dumps(
                {
                    "path": str(output_dir),
                    "generated_at": report["meta"]["generated_at"],
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )

        _print_devices(devices, console)
        print_report_paths(paths)
        if diff is not None and not args.quiet:
            _say("\n" + format_diff(diff), console, "bold")
        return report, output_dir

    try:
        network, gateway = _select_network(args, console)
        if not args.quiet:
            _say(f"Target network: {network}   Gateway: {gateway or 'unknown'}", console, "bold")
            if args.no_ports:
                _say("Port checks disabled.", console, "dim")
            else:
                _say(f"TCP ports: {len(_selected_ports(args))} selected", console, "dim")
        interfaces = detect_interfaces()
        interface_name = args.interface or (interfaces[0].name if interfaces else "")
    except ValueError as exc:
        _say(f"Error: {exc}", console, "red")
        return 2

    previous = baseline
    if previous is None and not args.router:
        # Compare with the most recent earlier scan automatically so the
        # dashboard shows a diff from the second scan onward.
        base = Path(args.output).expanduser()
        candidates = sorted(
            base.glob("scan-*/report.json"), key=lambda path: path.stat().st_mtime
        )
        if candidates:
            try:
                previous = load_report(candidates[-1])
            except (OSError, ValueError):
                previous = None

    first = True
    while True:
        try:
            devices = _collect_devices(args, network, gateway, store, console)
            if args.bluetooth and not args.fast:
                if first and not args.quiet:
                    _say("Scanning Bluetooth advertisements...", console, "dim")
                bluetooth = scan_bluetooth(args.bt_timeout)
            else:
                bluetooth = BluetoothScan(
                    supported=False,
                    error="" if args.fast else "skipped by user",
                )
        except ValueError as exc:
            _say(f"Error: {exc}", console, "red")
            return 2

        if bluetooth.error and first and not args.quiet and args.bluetooth:
            _say(f"Note: {bluetooth.error}", console, "yellow")

        scan_previous = None if args.router else previous
        report, output_dir = emit(devices, bluetooth, network, gateway, interface_name, scan_previous)
        previous = report

        if first and serve_web:
            from .web import serve_report

            serve_report(
                Path(args.output).expanduser() / "current",
                host="0.0.0.0" if args.web_lan else "127.0.0.1",
                port=args.web_port,
                open_browser=not args.no_open,
            )
            return 0

        if first and not args.no_open:
            if args.router:
                router = _find_router(devices, gateway or "")
                if router:
                    open_router_management(router, store, console)
                else:
                    _say("Router was not found or has no detected details.", console, "yellow")
            elif args.open_page:
                open_management_page(devices, store, console)
            elif sys.stdin.isatty():
                try:
                    answer = input("\nOpen a device management page now? [y/N] ").strip().lower()
                except (EOFError, OSError):
                    answer = ""
                if answer in {"y", "yes"}:
                    open_management_page(devices, store, console)
        elif first and args.open_page:
            open_management_page(devices, store, console)

        first = False
        if args.watch <= 0:
            break
        if not args.quiet:
            _say(f"\nWaiting {args.watch:g}s before the next scan (Ctrl+C to stop)...", console, "dim")
        time.sleep(args.watch)

    return 0


if __name__ == "__main__":  # pragma: no cover
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print("\nInterrupted.")
        raise SystemExit(130)
