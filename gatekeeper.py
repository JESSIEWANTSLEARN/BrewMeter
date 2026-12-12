"""
BrewMeter Windows Hotspot Gatekeeper (Phase 2)
----------------------------------------------
Run with Administrator privileges on Laptop 1 (192.168.137.1).
Intercepts Layer.NETWORK_FORWARD traffic via WinDivert (pydivert):
- Traffic addressed directly to 192.168.137.1 (BrewMeter Portal) always passes.
- Staff-whitelisted IPs (Laptop 2 / Owner) always pass.
- Guest IPs on 192.168.137.x pass external internet ONLY while expires_at > NOW().
- Expired or unclaimed guests have external internet packets dropped immediately,
  preserving the Walled-Garden local food menu on http://192.168.137.1:3000.
- Respects the Safe Simulation Mode toggle in /admin (logs instead of dropping).
"""

import os
import sqlite3
import sys
import threading
import time
from datetime import datetime, timezone

DB_PATH = os.environ.get("BREWMETER_DB", os.path.join(os.path.dirname(os.path.abspath(__file__)), "brewmeter.db"))
HOTSPOT_SUBNET_PREFIX = os.environ.get("HOTSPOT_PREFIX", "192.168.137.")
GATEWAY_IP = os.environ.get("GATEWAY_IP", "192.168.137.1")
REFRESH_INTERVAL_SEC = 2.0

state_lock = threading.Lock()
allowed_ips = set()
simulation_mode = False


def refresh_allowed_ips_loop():
    """Polls brewmeter.db every 2 seconds for active guest & staff IPs."""
    global allowed_ips, simulation_mode
    while True:
        try:
            conn = sqlite3.connect(DB_PATH, timeout=5.0)
            conn.row_factory = sqlite3.Row
            now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

            sim_row = conn.execute("SELECT value FROM settings WHERE key = 'simulation_mode'").fetchone()
            sim_flag = (sim_row["value"] == "1") if sim_row else False

            # 1. Staff whitelisted IPs
            staff_rows = conn.execute("SELECT DISTINCT ip_address FROM device_sessions WHERE is_staff = 1").fetchall()
            new_allowed = {r["ip_address"] for r in staff_rows}

            # 2. Active non-expired guest voucher IPs
            guest_rows = conn.execute(
                """
                SELECT DISTINCT d.ip_address
                FROM device_sessions d
                JOIN vouchers v ON v.id = d.voucher_id
                WHERE d.is_staff = 0
                  AND v.status = 'active'
                  AND v.expires_at IS NOT NULL
                  AND v.expires_at > ?
                """,
                (now_iso,),
            ).fetchall()
            new_allowed.update(r["ip_address"] for r in guest_rows)
            conn.close()

            with state_lock:
                allowed_ips = new_allowed
                simulation_mode = sim_flag
        except Exception as exc:
            print(f"[Gatekeeper] DB sync warning: {exc}")

        time.sleep(REFRESH_INTERVAL_SEC)


def is_packet_allowed(src_ip, dst_ip, dst_port=None):
    """Pure decision function (also unit-testable without WinDivert)."""
    # Local gateway traffic (BrewMeter portal, local DNS/DHCP) always allowed
    if src_ip == GATEWAY_IP or dst_ip == GATEWAY_IP:
        return True

    # Allow DHCP broadcasts so new phones can obtain 192.168.137.x IP addresses
    if dst_ip in ("255.255.255.255",) or dst_port in (67, 68):
        return True

    # Identify which side is the hotspot client
    client_ip = None
    if src_ip and src_ip.startswith(HOTSPOT_SUBNET_PREFIX):
        client_ip = src_ip
    elif dst_ip and dst_ip.startswith(HOTSPOT_SUBNET_PREFIX):
        client_ip = dst_ip

    # If packet is not related to the hotspot subnet, let it pass
    if not client_ip:
        return True

    with state_lock:
        if simulation_mode:
            return True
        return client_ip in allowed_ips


def main():
    try:
        import pydivert
    except ImportError:
        print("[Gatekeeper] ERROR: pydivert is not installed or you are not on Windows.")
        print("Install on Windows Laptop 1 with: pip install pydivert")
        sys.exit(1)

    print("=" * 60)
    print("  BrewMeter Windows Hotspot Gatekeeper (Layer.NETWORK_FORWARD)")
    print(f"  Gateway IP : {GATEWAY_IP}")
    print(f"  Subnet     : {HOTSPOT_SUBNET_PREFIX}0/24")
    print(f"  Database   : {DB_PATH}")
    print("=" * 60)

    t = threading.Thread(target=refresh_allowed_ips_loop, daemon=True)
    t.start()
    time.sleep(0.5)

    # Filter all forwarded IPv4 traffic passing through Laptop 1 ICS / Mobile Hotspot
    flt = "ip"
    try:
        with pydivert.WinDivert(flt, layer=pydivert.Layer.NETWORK_FORWARD) as w:
            print("[Gatekeeper] Active! Filtering forwarded hotspot packets. Press Ctrl+C to stop.")
            for packet in w:
                src_ip = packet.src_addr
                dst_ip = packet.dst_addr
                dst_port = getattr(packet, "dst_port", None)

                if is_packet_allowed(src_ip, dst_ip, dst_port):
                    w.send(packet)
                else:
                    # Drop packet silently (Walled-Garden cutoff for external internet)
                    pass
    except PermissionError:
        print("[Gatekeeper] ERROR: Administrator privileges required! Right-click -> Run as Administrator.")
        sys.exit(1)
    except KeyboardInterrupt:
        print("\n[Gatekeeper] Stopped cleanly.")


if __name__ == "__main__":
    main()
