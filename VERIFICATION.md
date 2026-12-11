# Verification checklist

Verified against **real local protocols**, real network evidence where this WSL
machine can see it, generated real reports, and mocked hardware tests. No
placeholder/demo output is shipped. Nothing below claims testing on hardware
that was not available.

## Original requirements

| Requirement | Status | Evidence / check |
|---|---|---|
| Detect local Wi‑Fi/Ethernet | Implemented + tested | `psutil` interface detection, gateway discovery; this environment has real Ethernet, Wi‑Fi not connected |
| List connected devices | Implemented + tested | nmap `-sn`, ARP/neighbour, ping fallback; real WSL gateway found |
| List all available devices | Implemented + tested | discovered + ARP + ping + mDNS/SSDP/ONVIF + NetBIOS in `--deep`; only devices responding on this network are shown |
| IP address | Implemented + tested | real scan output + tests |
| MAC address | Implemented + tested | nmap + ARP + OUI; real gateway `00:15:5D:B4:80:CF` verified against `ip neigh` |
| Hostname | Implemented + tested | reverse DNS + NetBIOS (`nbtstat -A`, `nmblookup`, broadcast) + mDNS + ONVIF; real `PC3.mshome.net`, `DESKTOP-9NQH6UJ`, `PC15`, etc. verified; per-SMB-device NetBIOS lookup |
| Manufacturer | Implemented + tested | bundled **36,963-entry** OUI data; real Microsoft gateway verified; safe fallback vendors |
| HTTP | Implemented + tested | real loopback server `HEAD /`, `Server`, HTML title |
| HTTPS | Implemented + tested | real loopback TLS server; certificate CN/SAN/issuer/expiry read; no certificate trust required |
| RTSP | Implemented + tested | real local server answers `OPTIONS`; `SETUP`, `PLAY`, stream data not sent/used; `--deep` sends credential-less `DESCRIBE`, reads only response status/headers, and checks whether authentication was required |
| Router | Implemented + tested | real gateway classified Router, confidence 0.99 |
| Computer | Implemented + tested | vendor/hostname/service heuristics + test fixture |
| Phone | Implemented + tested | vendor/hostname/port heuristics + test fixture; no real phone was on the network |
| Possible CCTV camera | Implemented + tested | vendor OUIs, RTSP/ONVIF ports, ONVIF/mDNS hints, HTTP/RTSP banners, HTTP titles, confidence + reasons; no physical camera on this network |
| Unknown device | Implemented + tested | weak-signal fallback, reasons, risk hints |
| Bluetooth publicly discoverable | Implemented + tested against fake BLE advertisements + real scan attempted | real adapter/service scan could not complete in this WSL environment; no pairing/connection attempted |
| Export JSON | Implemented + tested | `report.json`, round-trip load |
| Export CSV | Implemented + tested | `devices.csv`, quoting, CSV-injection prefix, generated output checked |
| Open official web-management page | Implemented + tested | only user-selected numbered `http://` / `https://` links; `webbrowser.open` called; no automatic login |
| Manual login reference files | Implemented + tested | `try.txt`, `try1.txt`, `~/.config/absearch/credentials.txt`, `--credentials`, packaged fallback |
| `(leave blank)` passwords | Implemented + tested | mapped to empty password + `<blank>` display |
| Filter header/separator lines | Implemented + tested | `try1.txt`, generated headers, prose rejected |
| Vendor-specific credentials | Implemented + tested | Hikvision, Dahua, Axis, Reolink, TP‑Link, Cisco, Ubiquiti, router, camera priority, generic fallback |
| No password guessing / brute force | Enforced + tested | no credentials are sent; `credential_attempts: 0`; credentials are reference-only |
| Camera ports | Implemented + tested | 554, 8000, 8080, 8443, 8554, 8899, 3702, 34567, 37777 + web ports; `--camera-ports`; `--full-ports` |
| Try to connect to camera ports | Implemented + tested | real TCP connect checks; no authentication or stream negotiation |
| Camera passwords in user-created files | Supported + tested | pairs can be added in `try.txt`, `try1.txt`, or `--credentials FILE`; used for manual reference only |
| `AB SEARCH` logo → ASCII | Implemented + tested | valid PNG verified; six-row **AB SEARCH** terminal wordmark; exact pixel-for-pixel conversion not claimed |
| Only scan authorized local subnet | Enforced + tested | confirmation prompt; `--yes`; private-network check; local-subnet check; `--local-subnet`; `/24`; external only with explicit `--allow-external` + `--allow-public` |

## Advanced requirements

| Feature | Status | Check |
|---|---|---|
| Real rescan in web UI | Implemented + tested | `POST /api/rescan` runs `cli.main`; status API; saved scan config; actual rescan verified; rescan localhost-only in LAN mode |
| Responsive phone UI | Implemented + tested | real Microsoft Edge checks at 320 / 360 / 390 / 420 / 480 / 700 / 800 / 1100 px; phone 390×844; no horizontal overflow; no inner overflow at 390 px |
| Clean offline web dashboard | Implemented + tested | no CDN/fonts/network assets; CSP; light/dark; typography/spacing; responsive; focus; keyboard; reduced-motion; empty/loading/error/success states; search; filters; sorting; cards/table; details; top ports; risk; discovery; copy; raw data |
| 23-check browser interaction audit | Passed | search, reset, category, CCTV-only, risk sort, table sort, details, copy IP, links, credentials, raw data, theme, no-match, clear, diff, top ports |
| Expert classification | Implemented + tested | evidence-backed scoring from gateway, OUI/manufacturer, NetBIOS/mDNS hostname, SMB, RDP, SSH, RTSP, ONVIF, HTTP titles/banners, TLS, camera/router/phone vendor + hostname patterns, port combinations; confidence + reasons; no inference from no evidence |
| Scan diff | Implemented + tested | new / missing / changed; added/removed ports; category changes; previous scan auto-baseline; `--baseline`; `--watch`; no overwrite in same second |
| Risk scoring | Implemented + tested | Info/Low/Medium/High/Critical; exposed RTSP, Telnet/FTP, HTTP-only, cleartext, remote desktop, camera ports, unknown vendor, no hostname, port count, documented defaults; reasons shown |
| Confidence | Implemented + tested | classification confidence; high/medium/low; classification evidence |
| Full-port scan | Implemented + tested | `--full-ports` creates 1–65535 list; bounded per-port timeout + concurrency; actual full-range device scan not run |
| Configurable subnet | Implemented + tested | `--network CIDR`, `--interface`, `--local-subnet`, validation |
| Configurable ports | Implemented + tested | `--ports 22,80,8000-8010`, `--camera-ports`, `--no-ports`, `--full-ports` |
| Configurable timeout/concurrency | Implemented + tested | `--timeout`, `--workers`, discovery/bluetooth timeouts |
| Progress | Implemented + tested | CLI progress messages; web scan status + rescan status |
| Windows + Linux | Implemented + tested partially | POSIX tested in WSL; native Windows 11 `.bat`, scan, dashboard, CP1252 fallback, gateway/ARP/ping/OUI, and discovery tested; `TRY_ME.bat`; no native Windows *camera* test claimed |
| Phone on LAN | Implemented + tested partially | `--web-lan`; read-only; WSL2 `netsh portproxy`, firewall, WSL IP + Windows LAN IP discovery; helper PowerShell script; syntax checked; no physical phone test |
| Reverse-engineering skill | Applied | source inspection; raw nmap/ARP/Windows/WSL evidence; packet/service parsing; captured-format fixtures; runtime checks; observed vs inferred vs unknown separated |
| Frontend-design-engine skill | Applied | real dashboard audit; type/color/spacing/layout/component responsive/accessibility/motion review; real Edge DOM + phone overflow checks; refinement |

## Automated checks

```bash
cd cctv
python -m pytest -q       # 77 checks in this build
python -m compileall -q absearch tests
```

Run `python -m absearch --local-subnet --yes --web` for a real authorized scan;
`python -m absearch --local-subnet --yes --web-lan` for LAN read-only viewing.

## Final computer acceptance test

- `python -m pytest -q` → **77 checks passed**
- `python -m compileall -q absearch tests` passed
- `python -m absearch --local-subnet --yes --deep --camera-ports ...` → real scan passed
- second real scan → automatic **scan diff** passed
- generated `report.json`, `devices.csv`, `index.html`, `scan-config.json`
- `inventory_reports/current` + timestamped scans + `latest.json`
- console script `absearch` from a clean venv (`pip install -e .`, `absearch --version`)
- `TRY_ME.sh` syntax checked; real launcher scan previously verified
- web serving `/`, `/report.json`, `/devices.csv`, `/index.html`
- real `POST /api/rescan` + `/api/status` → **scan complete**, no error
- real Edge computer widths **1024 / 1280 / 1440 / 1920** → no page overflow
- no browser exception/console errors
- `--no-bluetooth` does not print a “skipped” warning
- `TRY_ME.bat` / `TRY_ME.sh` open dashboard + start a real Fast scan
- inside UI: **Fast / Router / Camera / Full ports / Compare**
- scan type + Run scan
- **`i have permission` required only for router login help**, not scan or messages
- **connected-dashboard messages**: real `GET/POST /api/messages`, timestamped persistence, sender/recipient, size + rate limits, self-reported unverified names, XSS-safe `textContent`, explicit **not physical-device messaging**, physical/impersonation rejection tests
- `POST /api/rescan` accepts safe scan modes; localhost + scan authorization remain enforced
- `--router` scans only the real default gateway
- scan authorization accepts **`i am authorized to scan`**; router login accepts **`i have permission`**
- router output shows real IP/MAC/hostname/vendor + open ports where resolved
- router web page opens only for **manual** login; no credentials are sent/tested
- Router scan is built into `TRY_ME.bat` / `TRY_ME.sh`; no separate `TRY_ROUTER` launcher
- `--fast` real scan on this machine: **~35.9 s normal → ~3.7 s fast**;
  shorter discovery retries/timeouts, essential ports, no Bluetooth; results
  still come only from real probes

## Explicitly unverified

- No physical CCTV camera, Bluetooth peripheral, Wi‑Fi link, printer, phone, or
  factory-default login was tested.
- No login was attempted on any device.
- No camera stream was opened.
- No actual physical phone tested; Edge phone-viewport + LAN scaffolding tested.
- No actual WSL2 `netsh portproxy`, firewall, or mirrored-network change was
  applied because elevation was not available.
- No claim that every vendor banner, ONVIF variant, camera port, hostname
  resolver, or driver works; unreachable devices remain explicitly unlisted,
  unknown, or errored.
- The valid `AB SEARCH` PNG was verified, but pixel-exact image conversion was
  not claimed; terminal rendering uses a faithful `AB SEARCH` ASCII wordmark.
