import contextlib
import os
import sqlite3
import time

from werkzeug.security import generate_password_hash

SCHEMA = """
CREATE TABLE IF NOT EXISTS admin (
  id INTEGER PRIMARY KEY CHECK (id = 1), username TEXT NOT NULL, password_hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY, created INTEGER NOT NULL, last_used INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS networks (
  id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, vlan INTEGER, cidr TEXT UNIQUE,
  gateway TEXT NOT NULL DEFAULT '', note TEXT NOT NULL DEFAULT '', dhcp TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS hosts (
  id INTEGER PRIMARY KEY, network_id INTEGER NOT NULL REFERENCES networks(id) ON DELETE CASCADE,
  ip TEXT NOT NULL UNIQUE, ip_num INTEGER NOT NULL,
  hostname TEXT NOT NULL DEFAULT '', hostname_manual INTEGER NOT NULL DEFAULT 0,
  note TEXT NOT NULL DEFAULT '', online INTEGER, last_seen INTEGER);
CREATE TABLE IF NOT EXISTS ports (
  host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
  port INTEGER NOT NULL, proto TEXT NOT NULL, service TEXT NOT NULL DEFAULT '',
  manual INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (host_id, port, proto));
CREATE TABLE IF NOT EXISTS scans (
  id INTEGER PRIMARY KEY, network_id INTEGER NOT NULL REFERENCES networks(id) ON DELETE CASCADE,
  profile TEXT NOT NULL, status TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '',
  target TEXT NOT NULL DEFAULT '',
  started INTEGER NOT NULL, finished INTEGER);
"""


def data_dir():
    return os.environ.get("IPAM_DATA", "/data")


@contextlib.contextmanager
def connect():
    """Eine Transaktion: Commit bei Erfolg, Rollback bei Ausnahme."""
    con = sqlite3.connect(os.path.join(data_dir(), "ipam.db"), timeout=15)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys=ON")
    try:
        with con:
            yield con
    finally:
        con.close()


def init():
    old = os.umask(0o077)
    try:
        with connect() as con:
            con.execute("PRAGMA journal_mode=WAL")
            con.executescript(SCHEMA)
            # Datenbanken von vor den DHCP-Bereichen nachrüsten
            if "dhcp" not in {r["name"] for r in con.execute("PRAGMA table_info(networks)")}:
                con.execute("ALTER TABLE networks ADD COLUMN dhcp TEXT NOT NULL DEFAULT ''")
            # ... und von vor dem Scan einzelner Hosts
            if "target" not in {r["name"] for r in con.execute("PRAGMA table_info(scans)")}:
                con.execute("ALTER TABLE scans ADD COLUMN target TEXT NOT NULL DEFAULT ''")
    finally:
        os.umask(old)


def set_admin(username, password):
    with connect() as con:
        con.execute("INSERT OR REPLACE INTO admin VALUES (1,?,?)",
                    (username, generate_password_hash(password)))
        con.execute("DELETE FROM sessions")


# Tabellen- und Spaltennamen kommen nur aus dem eigenen Code, nie aus Eingaben.
def insert(con, table, values):
    cols = ",".join(values)
    marks = ",".join("?" * len(values))
    return con.execute(f"INSERT INTO {table} ({cols}) VALUES ({marks})", tuple(values.values())).lastrowid


def update(con, table, row_id, values):
    sets = ",".join(f"{c}=?" for c in values)
    con.execute(f"UPDATE {table} SET {sets} WHERE id=?", (*values.values(), row_id))


def save_manual_ports(con, host_id, ports):
    """Formularinhalt übernehmen: Gelöschte Ports entfernen, geänderte und neue als 'von Hand' führen."""
    old = {(r["port"], r["proto"]): r for r in con.execute("SELECT * FROM ports WHERE host_id=?", (host_id,))}
    for key in old.keys() - ports.keys():
        con.execute("DELETE FROM ports WHERE host_id=? AND port=? AND proto=?", (host_id, *key))
    for (port, proto), service in ports.items():
        row = old.get((port, proto))
        if row is None or row["service"] != service:
            con.execute("INSERT OR REPLACE INTO ports VALUES (?,?,?,?,1)", (host_id, port, proto, service))


def now():
    return int(time.time())
