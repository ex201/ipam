"""Verwaltung auf der Kommandozeile: set-password | import <datei.json>"""
import getpass
import json
import sys

from app import db, validate


def set_password():
    username = input("Benutzername [admin]: ").strip() or "admin"
    password = getpass.getpass("Neues Passwort (mind. 12 Zeichen): ")
    if len(password) < 12:
        sys.exit("Zu kurz: mindestens 12 Zeichen.")
    if password != getpass.getpass("Wiederholen: "):
        sys.exit("Die Passwörter stimmen nicht überein.")
    db.set_admin(username, password)
    print(f"Zugang für '{username}' gesetzt. Alle bestehenden Sitzungen sind abgemeldet.")


def import_json(path):
    """Ergänzt Netze und Hosts; bereits vorhandene Einträge bleiben unverändert."""
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    added = skipped = 0
    with db.connect() as con:
        for item in data.get("networks", []):
            values = validate.network(con, item, skip_overlap=True)
            if con.execute("SELECT 1 FROM networks WHERE name=? OR (cidr IS NOT NULL AND cidr=?)",
                           (values["name"], values["cidr"])).fetchone():
                skipped += 1
                continue
            validate.network(con, item)
            db.insert(con, "networks", values)
            added += 1
        for item in data.get("hosts", []):
            if con.execute("SELECT 1 FROM hosts WHERE ip=?", (item["ip"],)).fetchone():
                skipped += 1
                continue
            values, ports = validate.host(con, item)
            db.save_manual_ports(con, db.insert(con, "hosts", values), ports)
            added += 1
    print(f"{added} Einträge übernommen, {skipped} schon vorhanden.")


if __name__ == "__main__":
    db.init()
    if sys.argv[1:] == ["set-password"]:
        set_password()
    elif len(sys.argv) == 3 and sys.argv[1] == "import":
        try:
            import_json(sys.argv[2])
        except validate.Invalid as e:
            sys.exit(f"Abgebrochen, nichts übernommen: {e}")
    else:
        sys.exit(__doc__)
