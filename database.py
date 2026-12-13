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

    # Migrate existing menu_items table if image_path column is missing
    cols = {r["name"] for r in cur.execute("PRAGMA table_info(menu_items)").fetchall()}
    if "image_path" not in cols:
        cur.execute("ALTER TABLE menu_items ADD COLUMN image_path TEXT")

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
            ("Iced Spanish Latte", "Drinks", 150.0, 180, default_image_for_item("Iced Spanish Latte", "Drinks"), 1),
            ("Iced Matcha Latte", "Drinks", 160.0, 180, default_image_for_item("Iced Matcha Latte", "Drinks"), 1),
            ("Iced Americano", "Drinks", 125.0, 180, default_image_for_item("Iced Americano", "Drinks"), 1),
            ("Caramel Macchiato", "Drinks", 155.0, 180, default_image_for_item("Caramel Macchiato", "Drinks"), 1),
            ("Hot Cappuccino", "Drinks", 135.0, 180, default_image_for_item("Hot Cappuccino", "Drinks"), 1),
            ("Strawberry Milk", "Drinks", 145.0, 180, default_image_for_item("Strawberry Milk", "Drinks"), 1),
            # Snacks / Add-Ons (₱70-₱119 -> 1.5 Hours / 90 mins)
            ("Butter Croissant", "Snacks", 95.0, 90, default_image_for_item("Butter Croissant", "Snacks"), 1),
            ("Chocolate Chip Cookie", "Snacks", 85.0, 90, default_image_for_item("Chocolate Chip Cookie", "Snacks"), 1),
            ("Banana Walnut Loaf", "Snacks", 90.0, 90, default_image_for_item("Banana Walnut Loaf", "Snacks"), 1),
            ("Garlic Cream Cheese Bun", "Snacks", 110.0, 90, default_image_for_item("Garlic Cream Cheese Bun", "Snacks"), 1),
            ("Brewed Coffee Refill", "Snacks", 75.0, 90, default_image_for_item("Brewed Coffee Refill", "Snacks"), 1),
            # Meals (₱120+ -> 3.0 Hours / 180 mins)
            ("Tuna Pesto Pasta", "Meals", 185.0, 180, default_image_for_item("Tuna Pesto Pasta", "Meals"), 1),
            ("Grilled Cheese & Fries", "Meals", 165.0, 180, default_image_for_item("Grilled Cheese & Fries", "Meals"), 1),
        ]
        cur.executemany(
            "INSERT INTO menu_items (name, category, price_php, bonus_minutes, image_path, is_available) VALUES (?, ?, ?, ?, ?, ?)",
            seed_menu,
        )
    else:
        # Upgrade empty or legacy SVG placeholder paths to real local photographs
        rows = cur.execute("SELECT id, name, category, image_path FROM menu_items").fetchall()
        for r in rows:
            if not r["image_path"] or r["image_path"].startswith("/static/menu_art/"):
                cur.execute(
                    "UPDATE menu_items SET image_path = ? WHERE id = ?",
                    (default_image_for_item(r["name"], r["category"]), r["id"]),
                )

    conn.commit()
    conn.close()


def default_image_for_item(name, category=""):
    """Returns a local real photograph path based on menu item name/category."""
    text = f"{name or ''} {category or ''}".lower()
    if "matcha" in text or "green tea" in text:
        return "/static/images/menu-matcha.jpg"
    if "strawberry" in text or "berry" in text or "pink" in text:
        return "/static/images/menu-strawberry.jpg"
    if "cappuccino" in text or "hot" in text or "brewed" in text or "espresso" in text or "refill" in text:
        return "/static/images/menu-hot-coffee.jpg"
    if "croissant" in text or "bun" in text or "pastry" in text or "bread" in text:
        return "/static/images/menu-croissant.jpg"
    if "cookie" in text or "loaf" in text or "cake" in text or "brownie" in text or "muffin" in text:
        return "/static/images/menu-cookie.jpg"
    if "pasta" in text or "pesto" in text or "carbonara" in text or "noodle" in text or "rice" in text:
        return "/static/images/menu-pasta.jpg"
    if "cheese" in text or "sandwich" in text or "toast" in text or "fries" in text or "meal" in text:
        return "/static/images/menu-sandwich.jpg"
    if "snack" in text:
        return "/static/images/menu-croissant.jpg"
    return "/static/images/menu-iced-latte.jpg"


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
