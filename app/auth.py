"""Anmeldung: Sitzungen liegen serverseitig in der Datenbank, im Cookie steht nur ein Zufallswert."""
import hashlib
import hmac
import secrets
import threading

from flask import abort, g, redirect, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from . import db

IDLE = 2 * 3600        # Abmeldung nach 2 Stunden ohne Aktivität
ABSOLUTE = 12 * 3600   # spätestens nach 12 Stunden neu anmelden
MAX_FAILS, LOCK = 5, 15 * 60

_DUMMY = generate_password_hash(secrets.token_hex())
_fails = {}            # IP → [Zeitpunkte der Fehlversuche]
_guard = threading.Lock()


def _hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


def _throttled(ip, add=False):
    now = db.now()
    with _guard:
        for key in [k for k, v in _fails.items() if v[-1] < now - LOCK]:
            del _fails[key]
        recent = [t for t in _fails.get(ip, []) if t > now - LOCK]
        if add:
            recent.append(now)
            _fails[ip] = recent
        return len(recent) >= MAX_FAILS


def login(username, password):
    """Gibt None bei Erfolg zurück, sonst einen Fehlertext."""
    ip = request.remote_addr
    # Vor der Prüfung zählen, damit parallele Versuche die Sperre nicht umgehen
    if _throttled(ip):
        return "Zu viele Fehlversuche. Bitte in 15 Minuten erneut versuchen."
    _throttled(ip, add=True)
    with db.connect() as con:
        admin = con.execute("SELECT * FROM admin").fetchone()
    ok = check_password_hash(admin["password_hash"] if admin else _DUMMY, password[:1000])
    if not (admin and ok and hmac.compare_digest(username.encode(), admin["username"].encode())):
        print(f"Login fehlgeschlagen von {ip}", flush=True)
        return "Benutzername oder Passwort ist falsch."
    with _guard:
        _fails.pop(ip, None)
    token, now = secrets.token_urlsafe(32), db.now()
    with db.connect() as con:
        con.execute("DELETE FROM sessions WHERE last_used<? OR created<?", (now - IDLE, now - ABSOLUTE))
        con.execute("INSERT INTO sessions VALUES (?,?,?)", (_hash(token), now, now))
    session.clear()
    session["token"] = token
    session["csrf"] = secrets.token_urlsafe(32)
    print(f"Login erfolgreich von {ip}", flush=True)
    return None


def logout():
    with db.connect() as con:
        con.execute("DELETE FROM sessions WHERE token_hash=?", (_hash(session.get("token", "")),))
    session.clear()


def logged_in():
    token = session.get("token")
    if not token:
        return False
    now = db.now()
    with db.connect() as con:
        row = con.execute("SELECT * FROM sessions WHERE token_hash=?", (_hash(token),)).fetchone()
        if not row or row["last_used"] < now - IDLE or row["created"] < now - ABSOLUTE:
            return False
        # Die automatische Scan-Abfrage soll die Sitzung nicht wachhalten
        if request.endpoint != "scan_status" and row["last_used"] < now - 60:
            con.execute("UPDATE sessions SET last_used=? WHERE token_hash=?", (now, row["token_hash"]))
    return True


def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


def guard():
    """Läuft vor jeder Anfrage: alles außer Login, Healthcheck und statischen Dateien ist geschützt."""
    expected = session.get("csrf")
    if request.method == "POST" and not (expected and hmac.compare_digest(
            expected.encode(), request.form.get("csrf", "").encode())):
        abort(400, "Das Formular ist abgelaufen. Bitte die Seite neu laden.")
    g.user = False
    if request.endpoint in ("healthz", "static"):
        return None
    g.user = logged_in()
    if not g.user and request.endpoint != "login":
        return redirect(url_for("login"))
    return None
