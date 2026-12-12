# BrewMeter — Study Café Wi-Fi & Table-Time Monetization System

Turn five-hour table campers into repeat buyers at ₱0 extra hardware cost.

## Project Structure
- `app.py` — Flask web application (Guest Portal, Live Timer & Menu, Cashier Terminal, Owner Admin, Captive Portal probes, CSV export)
- `database.py` — SQLite WAL-mode database (`brewmeter.db`), 5 core tables, seeded café menu & settings, ARP MAC resolution
- `gatekeeper.py` — Windows Hotspot Packet Filter (`pydivert` / `Layer.NETWORK_FORWARD`) enforcing Walled-Garden 00:00 cutoff
- `templates/` — `portal.html`, `session.html`, `cashier.html`, `admin.html`
- `static/css/style.css` — 100% offline stylesheet (zero CDN dependencies)
- `setup_firewall.bat` — One-time Administrator script to open TCP Ports 3000 & 80 on Laptop 1
- `start_server.bat` & `start_gatekeeper.bat` — One-click Windows launchers

## Quick Start (Laptop 1 — Server & Hotspot Gateway)
1. Connect Laptop 1 to your DITO 4G/5G Modem via LAN cable (keep the modem's own Wi-Fi private).
2. Enable **Windows Mobile Hotspot** on Laptop 1 and name it `BrewMeter_Study_WiFi` (open network, gateway IP `192.168.137.1`).
3. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
4. Right-click `setup_firewall.bat` -> **Run as Administrator** (one-time setup).
5. Run `start_server.bat` (starts web server on `http://192.168.137.1:3000`).
6. Right-click `start_gatekeeper.bat` -> **Run as Administrator** (enforces real packet cutoff for unclaimed/expired devices).

## URLs & Default PINs
- **Guest Portal:** `http://192.168.137.1:3000/portal`
- **Guest Live Session & Menu:** `http://192.168.137.1:3000/session`
- **Cashier Terminal (Laptop 2):** `http://192.168.137.1:3000/cashier` — Default PIN: `1234` (auto-whitelists Laptop 2)
- **Owner Admin (Laptop 1):** `http://192.168.137.1:3000/admin` — Default PIN: `9999`
