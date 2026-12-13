import os
import re
import sqlite3
import subprocess
from datetime import datetime, timezone

DB_PATH = os.environ.get("BREWMETER_DB", os.path.join(os.path.dirname(os.path.abspath(__file__)), "brewmeter.db"))


def utc_now():
    return datetime.now(timezone.utc)


def utc_now_iso():
    return utc_now().strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso(ts):
    if not ts:
        return None
    ts = ts.replace("Z", "+00:00")
    return datetime.fromisoformat(ts)


def get_db():
    conn = sqlite3.connect(DB_PATH, timeout=10.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    return conn


def init_db():
    conn = get_db()
    cur = conn.cursor()

    cur.executescript("""
        CREATE TABLE IF NOT EXISTS vouchers (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            code TEXT UNIQUE NOT NULL,
            tier_name TEXT NOT NULL,
            duration_minutes REAL NOT NULL,
            max_devices INTEGER NOT NULL DEFAULT 2,
            status TEXT NOT NULL DEFAULT 'unused',
            claimed_at TEXT,
            expires_at TEXT,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS device_sessions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            voucher_id INTEGER,
            ip_address TEXT NOT NULL,
            mac_address TEXT,
            device_label TEXT,
            is_staff INTEGER NOT NULL DEFAULT 0,
            last_seen_at TEXT NOT NULL,
            FOREIGN KEY (voucher_id) REFERENCES vouchers(id) ON DELETE CASCADE
        );

        CREATE INDEX IF NOT EXISTS idx_device_ip ON device_sessions(ip_address);
        CREATE INDEX IF NOT EXISTS idx_device_voucher ON device_sessions(voucher_id);

        CREATE TABLE IF NOT EXISTS menu_items (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            category TEXT NOT NULL,
            price_php REAL NOT NULL,
            bonus_minutes INTEGER NOT NULL,
            image_path TEXT,
            is_available INTEGER NOT NULL DEFAULT 1
        );

        CREATE TABLE IF NOT EXISTS counter_orders (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            voucher_id INTEGER,
            order_type TEXT NOT NULL DEFAULT 'Dine In',
            table_number TEXT NOT NULL DEFAULT 'Counter',
            items_summary TEXT NOT NULL,
            subtotal_php REAL NOT NULL,
            discount_php REAL NOT NULL DEFAULT 0,
            total_php REAL NOT NULL,
            payment_method TEXT NOT NULL DEFAULT 'Cash',
            created_at TEXT NOT NULL,
            FOREIGN KEY (voucher_id) REFERENCES vouchers(id) ON DELETE SET NULL
        );

        CREATE TABLE IF NOT EXISTS extension_orders (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            voucher_id INTEGER NOT NULL,
            table_number TEXT NOT NULL,
            items_summary TEXT NOT NULL,
            total_php REAL NOT NULL,
            bonus_minutes INTEGER NOT NULL,
            payment_method TEXT NOT NULL,
            gcash_ref_no TEXT UNIQUE,
            status TEXT NOT NULL DEFAULT 'pending',
            created_at TEXT NOT NULL,
            approved_at TEXT,
            FOREIGN KEY (voucher_id) REFERENCES vouchers(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS settings (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
    """)

    # Seed default settings if missing
    default_settings = {
        "cafe_name": "BrewMeter Study Café",
        "portal_host": "192.168.137.1:3000",
        "gcash_number": "0917-123-4567",
        "gcash_account_name": "BrewMeter Café PH",
        "gcash_qr_path": "/static/default_gcash_qr.svg",
        "cashier_pin": "1234",
        "admin_pin": "9999",
        "simulation_mode": "0",
    }
    for k, v in default_settings.items():
        cur.execute("INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)", (k, v))

    # Seed default study café menu items if empty
    count = cur.execute("SELECT COUNT(*) FROM menu_items").fetchone()[0]
    if count == 0:
        seed_menu = [
            # Drinks (₱120+ -> 3.0 Hours / 180 mins)
            ("Iced Spanish Latte", "Drinks", 150.0, 180, 1),
            ("Iced Matcha Latte", "Drinks", 160.0, 180, 1),
            ("Iced Americano", "Drinks", 125.0, 180, 1),
            ("Caramel Macchiato", "Drinks", 155.0, 180, 1),
            ("Hot Cappuccino", "Drinks", 135.0, 180, 1),
            ("Strawberry Milk", "Drinks", 145.0, 180, 1),
            # Snacks / Add-Ons (₱70-₱119 -> 1.5 Hours / 90 mins)
            ("Butter Croissant", "Snacks", 95.0, 90, 1),
            ("Chocolate Chip Cookie", "Snacks", 85.0, 90, 1),
            ("Banana Walnut Loaf", "Snacks", 90.0, 90, 1),
            ("Garlic Cream Cheese Bun", "Snacks", 110.0, 90, 1),
            ("Brewed Coffee Refill", "Snacks", 75.0, 90, 1),
            # Meals (₱120+ -> 3.0 Hours / 180 mins)
            ("Tuna Pesto Pasta", "Meals", 185.0, 180, 1),
            ("Grilled Cheese & Fries", "Meals", 165.0, 180, 1),
        ]
        cur.executemany(
            "INSERT INTO menu_items (name, category, price_php, bonus_minutes, is_available) VALUES (?, ?, ?, ?, ?)",
            seed_menu,
        )

    conn.commit()
    conn.close()


def get_settings(conn=None):
    close_after = False
    if conn is None:
        conn = get_db()
        close_after = True
    rows = conn.execute("SELECT key, value FROM settings").fetchall()
    result = {r["key"]: r["value"] for r in rows}
    if close_after:
        conn.close()
    return result


def resolve_mac_from_arp(ip_address):
    """Resolve client MAC address from Windows/Linux ARP table."""
    if not ip_address or ip_address in ("127.0.0.1", "::1", "localhost"):
        return f"LOCAL-{ip_address}"
    try:
        output = subprocess.check_output(["arp", "-a", ip_address], stderr=subprocess.DEVNULL, text=True, timeout=1.5)
        match = re.search(r"([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}", output)
        if match:
            return match.group(0).upper().replace("-", ":")
    except Exception:
        pass
    return f"IP-{ip_address}"


def detect_device_label(user_agent):
    ua = (user_agent or "").lower()
    if "iphone" in ua:
        return "iPhone"
    if "ipad" in ua:
        return "iPad"
    if "android" in ua:
        return "Android Phone"
    if "windows" in ua:
        return "Windows Laptop"
    if "macintosh" in ua or "mac os" in ua:
        return "MacBook"
    if "linux" in ua:
        return "Linux Laptop"
    return "Guest Device"
