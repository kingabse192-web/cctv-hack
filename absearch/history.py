"""Scan-to-scan comparison for baselines and watch mode."""

from __future__ import annotations

import ipaddress
import json
from pathlib import Path
from typing import Any


def _device_index(report: dict[str, Any]) -> dict[str, dict[str, Any]]:
    network = None
    network_text = str((report.get("meta") or {}).get("network") or "")
    if network_text:
        try:
            network = ipaddress.ip_network(network_text, strict=False)
        except ValueError:
            network = None

    indexed: dict[str, dict[str, Any]] = {}
    for device in report.get("devices", []):
        ip = str(device.get("ip") or "")
        if not ip:
            continue
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if address.is_unspecified or address.is_multicast:
            continue
        if network is not None:
            if address not in network:
                continue
            if address == network.network_address or address == network.broadcast_address:
                continue
        indexed[ip] = device
    return indexed


def _brief(device: dict[str, Any]) -> dict[str, Any]:
    return {
        "ip": device.get("ip", ""),
        "mac": device.get("mac", ""),
        "hostname": device.get("hostname", ""),
        "vendor": device.get("vendor", ""),
        "category": device.get("category", ""),
        "ports": [port.get("port") for port in device.get("ports", [])],
        "risk": device.get("risk", {}),
    }


def _identity(device: dict[str, Any]) -> str:
    """Best stable key for recognising a device when its IP changes."""

    mac = str(device.get("mac") or "").strip().lower()
    if mac:
        return "mac:" + mac
    hostname = str(device.get("hostname") or "").strip().lower().rstrip(".")
    if hostname:
        return "host:" + hostname
    return ""


def _match_key(device: dict[str, Any]) -> str:
    return _identity(device) or ("ip:" + str(device.get("ip") or ""))


def _risk(device: dict[str, Any]) -> dict[str, Any]:
    risk = device.get("risk") or {}
    return risk if isinstance(risk, dict) else {}


def _findings(device: dict[str, Any]) -> set[str]:
    findings = _risk(device).get("findings") or []
    return {str(item) for item in findings if str(item) != "no high-signal exposure observed"}


def compare_reports(previous: dict[str, Any], current: dict[str, Any]) -> dict[str, Any]:
    """Return a compact, human-readable diff between two reports."""

    before = _device_index(previous)
    after = _device_index(current)

    new_ips = sorted(set(after) - set(before))
    missing_ips = sorted(set(before) - set(after))
    changed: list[dict[str, Any]] = []

    for ip in sorted(set(before) & set(after)):
        old, new = before[ip], after[ip]
        old_ports = {item.get("port") for item in old.get("ports", [])}
        new_ports = {item.get("port") for item in new.get("ports", [])}
        added = sorted((new_ports - old_ports), key=lambda value: (value is None, value or 0))
        removed = sorted((old_ports - new_ports), key=lambda value: (value is None, value or 0))
        category_changed = old.get("category") != new.get("category")
        if added or removed or category_changed:
            changed.append(
                {
                    "ip": ip,
                    "hostname": new.get("hostname", ""),
                    "added_ports": added,
                    "removed_ports": removed,
                    "category_before": old.get("category", ""),
                    "category_after": new.get("category", ""),
                }
            )

    # Recognise IP changes only when a stable MAC/hostname identity exists.
    before_identity = {
        _identity(device): device for device in before.values() if _identity(device)
    }
    after_identity = {
        _identity(device): device for device in after.values() if _identity(device)
    }
    ip_changes: list[dict[str, Any]] = []
    for key in sorted(set(before_identity) & set(after_identity)):
        old, new = before_identity[key], after_identity[key]
        old_ip, new_ip = old.get("ip", ""), new.get("ip", "")
        if old_ip == new_ip:
            continue
        ip_changes.append(
            {
                "identity": key,
                "mac": new.get("mac", "") or old.get("mac", ""),
                "hostname": new.get("hostname", "") or old.get("hostname", ""),
                "vendor": new.get("vendor", "") or old.get("vendor", ""),
                "ip_before": old_ip,
                "ip_after": new_ip,
            }
        )

    # Risk comparison.  MAC is preferred, then hostname, then IP.  We report
    # newly added findings separately from findings that have cleared.
    before_match = {_match_key(device): device for device in before.values()}
    after_match = {_match_key(device): device for device in after.values()}
    risk_changes: list[dict[str, Any]] = []
    new_risk_warnings = 0
    for key in sorted(set(before_match) & set(after_match)):
        old, new = before_match[key], after_match[key]
        before_findings = _findings(old)
        after_findings = _findings(new)
        added_findings = sorted(after_findings - before_findings)
        cleared_findings = sorted(before_findings - after_findings)
        level_before = _risk(old).get("level", "Info")
        level_after = _risk(new).get("level", "Info")
        score_before = int(_risk(old).get("score", 0) or 0)
        score_after = int(_risk(new).get("score", 0) or 0)
        new_risk_warnings += len(added_findings)
        if added_findings or cleared_findings or level_before != level_after or score_before != score_after:
            risk_changes.append(
                {
                    "ip": new.get("ip", ""),
                    "hostname": new.get("hostname", ""),
                    "mac": new.get("mac", ""),
                    "identity": key,
                    "added_findings": added_findings,
                    "cleared_findings": cleared_findings,
                    "level_before": level_before,
                    "level_after": level_after,
                    "score_before": score_before,
                    "score_after": score_after,
                }
            )

    return {
        "baseline_generated_at": previous.get("meta", {}).get("generated_at", ""),
        "current_generated_at": current.get("meta", {}).get("generated_at", ""),
        "new": [_brief(after[ip]) for ip in new_ips],
        "missing": [_brief(before[ip]) for ip in missing_ips],
        "changed": changed,
        "ip_changes": ip_changes,
        "risk_changes": risk_changes,
        "summary": {
            "new": len(new_ips),
            "missing": len(missing_ips),
            "changed": len(changed),
            "ip_changes": len(ip_changes),
            "risk_changes": len(risk_changes),
            "new_risk_warnings": new_risk_warnings,
        },
    }


def load_baseline(path: str | Path) -> dict[str, Any]:
    path = Path(path)
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or "devices" not in data:
        raise ValueError(f"{path} does not look like an AB Search report")
    return data


def format_diff(diff: dict[str, Any]) -> str:
    summary = diff.get("summary", {})
    lines = [
        "Changes since baseline: "
        f"{summary.get('new', 0)} new, "
        f"{summary.get('missing', 0)} missing, "
        f"{summary.get('changed', 0)} changed, "
        f"{summary.get('ip_changes', 0)} IP change(s), "
        f"{summary.get('new_risk_warnings', 0)} new risk warning(s)"
    ]
    for item in diff.get("new", []):
        lines.append(f"  + {item['ip']}  {item.get('hostname') or item.get('vendor') or ''}")
    for item in diff.get("missing", []):
        lines.append(f"  - {item['ip']}  {item.get('hostname') or item.get('vendor') or ''}")
    for item in diff.get("changed", []):
        detail = []
        if item.get("added_ports"):
            detail.append("+" + ",".join(str(p) for p in item["added_ports"]))
        if item.get("removed_ports"):
            detail.append("-" + ",".join(str(p) for p in item["removed_ports"]))
        if item.get("category_before") != item.get("category_after"):
            detail.append("category changed")
        lines.append(f"  ~ {item['ip']}  {' '.join(detail)}")
    for item in diff.get("ip_changes", []):
        lines.append(f"  IP {item.get('ip_before')} -> {item.get('ip_after')}  {item.get('hostname') or item.get('mac') or ''}")
    for item in diff.get("risk_changes", []):
        for finding in item.get("added_findings", []):
            lines.append(f"  ! {item['ip']}  NEW RISK  {finding}")
        if item.get("level_before") != item.get("level_after"):
            lines.append(f"  ! {item['ip']}  risk {item.get('level_before')} -> {item.get('level_after')}")
    return "\n".join(lines)
