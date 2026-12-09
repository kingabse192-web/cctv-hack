# AB Search 😊

**Real local-network + CCTV inventory. No fake results.**

**Made by [Absalew Belayneh](https://github.com/kingabse192-web)**

Repository: **https://github.com/kingabse192-web/cctv-hack**

AB Search scans your **own / authorized local Wi‑Fi or Ethernet network** and shows real connected devices, possible CCTV cameras, open ports/services, risk warnings, and what changed since your last scan.

> **Permission first.** Only scan networks and devices you own or are explicitly authorized to test.
>
> **No automatic login.** No password guessing, brute force, password sending, or testing. Credential notes are only a reference for **you** to log in manually.
>
> **No camera streams.** Camera ports are checked, but no stream is opened.

---

## Simple first run

### Windows 11

1. Install **Python 3.10+** from [python.org](https://www.python.org/downloads/windows/).
   Check **“Add python.exe to PATH.”**
2. Install **Nmap** from [nmap.org](https://nmap.org/download.html).
   Check **“Add Nmap to PATH.”**
3. Go to your project folder:

```cmd
cd /d "C:\Users\aho ami\Desktop\cctv"
```

Or clone it first:

```cmd
git clone https://github.com/kingabse192-web/cctv-hack.git
cd cctv-hack
```

#### Scan only your router

Double-click:

```text
TRY_ME.bat
```

Choose **2. Router**, or run `TRY_ME.bat router`.

It will install/update in a private `.venv`, scan only the router/gateway, show real info + open ports, show credential **reference** for **manual** login, and open the router page. You type any login yourself.

When it asks:

```text
i have permission
```

Type that **only if you own the router or are allowed to test it**, then press Enter.

#### Scan the whole local network

Double-click:

```text
TRY_ME.bat
```

It starts a **fast real scan** of your local subnet and opens the dashboard.

Open:

```text
http://127.0.0.1:8765/
```

Stop with **Ctrl+C**.

#### Windows scan folder

```text
C:\Users\aho ami\Desktop\cctv\inventory_reports\
```

---

### Linux

1. Install Python 3.10+, Nmap, and Git:

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip nmap git bluez
```

2. Clone + install:

```bash
git clone https://github.com/kingabse192-web/cctv-hack.git
cd cctv-hack
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

3. Scan only your router:

```bash
python -m absearch --router --fast
# type: i have permission
```

4. Scan your whole local `/24` + dashboard:

```bash
python -m absearch --local-subnet --fast --web
# type: i have permission
```

Or run the launcher:

```bash
bash TRY_ME.sh 2       # router only; or: bash TRY_ME.sh router
# or
bash TRY_ME.sh 1       # local network + dashboard
```

Open **http://127.0.0.1:8765/**. Stop with **Ctrl+C**.

Reports are saved in `inventory_reports/`.

---

## What it finds

- **Real connected devices**
  - IP address
  - MAC address
  - hostname: reverse DNS / NetBIOS / mDNS
  - manufacturer: real OUI database, not a tiny hardcoded list
  - gateway + connection details where available
- **Categories**
  - Router
  - Computer
  - Phone
  - Possible CCTV camera
  - Unknown device
- **Open ports + services**
  - HTTP / HTTPS
  - RTSP
  - SSH
  - Telnet
  - FTP
  - SMB
  - ONVIF
  - other common services
  - optional **full port range**
  - service banners + HTTP titles + TLS details where available
- **Possible cameras**
  - known camera vendors: Hikvision, Dahua, Axis, Reolink, Amcrest, Wyze, Tapo, etc.
  - RTSP / ONVIF ports
  - ONVIF + mDNS + SSDP discovery
  - camera-like banners/page titles
  - **confidence** + real reasons
- **Risk warnings**
  - Info / Low / Medium / High / Critical
  - exposed Telnet / FTP
  - exposed or unauthenticated RTSP checks where safe
  - HTTP-only admin
  - many open ports
  - unknown manufacturer / no hostname
  - other documented reasons
- **Scan comparison**
  - new / disappeared devices
  - opened / closed ports
  - IP changes
  - new / cleared risk warnings
  - risk-level changes
  - timestamped scans
  - `--baseline`, `--watch`, dashboard diff
- **Clean web dashboard**
  - search + filters + sorting
  - cards + table view
  - risk badges + ports + service details
  - rescan + auto-refresh
  - JSON / CSV export
  - light/dark theme
  - responsive desktop + phone layout
  - offline: no CDN, no external fonts

---

## Common commands

```bash
# Fast real scan + dashboard
python -m absearch --local-subnet --fast --web

# Scan only router + show MANUAL login reference + open page
python -m absearch --router --fast

# Deeper real scan: ONVIF/mDNS/SSDP/NetBIOS + TLS + camera ports
python -m absearch --local-subnet --fast --deep --camera-ports --web

# Choose a network
python -m absearch --network 192.168.1.0/24 --fast --web

# Full port range (slower)
python -m absearch --local-subnet --fast --full-ports

# Compare with a previous scan
python -m absearch --local-subnet --fast --baseline inventory_reports/scan-OLD/report.json

# Watch for changes every 60 seconds
python -m absearch --local-subnet --fast --watch 60
```

The router option in **`TRY_ME`** does **not** pass `--yes`; it asks:

```text
Type 'i have permission' to continue:
```

Answer only if you are authorized. Other scan options print a notice and use
your explicit run of the launcher as confirmation; `--yes` can skip the prompt.

---

## Manual login reference files

AB Search reads reference credentials from:

```text
try.txt
try1.txt
```

You can add your own **manual** reference file:

```bash
python -m absearch --router --fast --credentials my-credentials.txt
```

Simple format:

```text
admin | admin
admin | (leave blank)
root  | root
```

Headers/separator lines are skipped. `(leave blank)` means an empty password.

**AB Search never sends these values.** It only displays them; **you** type any real password yourself in the router page.

---

## Reports

Each scan creates a timestamped folder:

```text
inventory_reports/scan-YYYYmmdd-HHMMSS/
├── report.json
├── devices.csv
└── index.html
```

The latest report is also written to `inventory_reports/current/`.

You can open `index.html` in any browser without internet.

---

## Help

```bash
python -m absearch --help
python -m pytest -q          # development tests
```

Project docs:

- [GUIDE.md](GUIDE.md) — full guide
- [ARCHITECTURE.md](ARCHITECTURE.md) — how it works
- [VERIFICATION.md](VERIFICATION.md) — tested checklist + honest unknowns
- [AUTHORS.md](AUTHORS.md) — credits

---

## Made by

**Absalew Belayneh** — [GitHub: kingabse192-web](https://github.com/kingabse192-web)

Built as an authorized-network security/inventory tool. Real scans only; no placeholder/demo output.

**License:** [MIT](LICENSE)
