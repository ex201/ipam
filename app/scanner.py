"""Scans mit fping und nmap. Läuft ohne root, daher TCP-Connect-Scan (kein UDP, keine MAC-Adressen)."""
import ipaddress
import subprocess
import threading
import time
import xml.etree.ElementTree as ET

from . import db, validate

PROFILES = {
    "hosts": "Nur Hosts finden",
    "standard": "Hosts und Ports 1–10000",
    "full": "Hosts und alle 65535 Ports",
}
HOST_PROFILES = {
    "hosts": "Nur Erreichbarkeit und Name",
    "standard": "Ports 1–10000",
    "full": "Alle 65535 Ports",
}
PORT_LIMIT = {"standard": 10000, "full": 65535}
TIMEOUT = 2 * 3600

_lock = threading.Lock()
_current = None  # {"id", "cancel", "proc"} des laufenden Scans


class Cancelled(Exception):
    pass


def recover():
    """Nach einem Neustart kann kein Scan mehr laufen."""
    with db.connect() as con:
        con.execute("UPDATE scans SET status='error', detail='Durch Neustart abgebrochen', finished=? "
                    "WHERE status='running'", (db.now(),))


def start(network_id, profile, target=""):
    """Scannt das ganze Netz oder, mit target, nur diese eine Adresse daraus."""
    global _current
    with _lock:
        if _current:
            raise validate.Invalid("Es läuft schon ein Scan. Bitte warten oder abbrechen.")
        with db.connect() as con:
            net = con.execute("SELECT cidr FROM networks WHERE id=?", (network_id,)).fetchone()
            cidr = f"{target}/32" if target and net and net["cidr"] else net and net["cidr"]
            if profile not in PROFILES or not validate.scannable(cidr):
                raise validate.Invalid("Dieses Netz kann nicht gescannt werden (nur private Netze bis /22).")
            scan_id = db.insert(con, "scans", {"network_id": network_id, "profile": profile, "status": "running",
                                               "target": target, "started": db.now(), "detail":
                                               f"Prüfe {target} …" if target else "Suche erreichbare Hosts …"})
        _current = {"id": scan_id, "cancel": False, "proc": None, "deadline": time.monotonic() + TIMEOUT}
        threading.Thread(target=_work, args=(_current, network_id, cidr, profile, target), daemon=True).start()


def cancel():
    with _lock:
        if _current:
            _current["cancel"] = True
            if _current["proc"]:
                _current["proc"].terminate()


def running():
    return _current is not None


def _run(job, args, stdin=None, ok=(0,)):
    """Startet ein Programm ohne Shell; Argumente stammen nur aus geprüften Werten."""
    with _lock:
        if job["cancel"]:
            raise Cancelled
        proc = job["proc"] = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                              stderr=subprocess.PIPE, text=True, errors="replace")
    try:
        out, err = proc.communicate(stdin, timeout=max(1, job["deadline"] - time.monotonic()))
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate()
        raise RuntimeError("Zeitlimit von 2 Stunden erreicht") from None
    finally:
        job["proc"] = None
    if job["cancel"]:
        raise Cancelled
    if proc.returncode not in ok:
        raise RuntimeError(f"{args[0]}: {err.strip()[-200:] or 'Fehler ' + str(proc.returncode)}")
    return out


def parse_nmap(xml):
    """nmap-XML → {ip: {"up", "hostname", "ports": {port: dienst}}}"""
    result = {}
    for h in ET.fromstring(xml).findall("host"):
        addr = h.find("address[@addrtype='ipv4']")
        if addr is None:
            continue
        name = h.find("hostnames/hostname[@type='PTR']")
        hostname = name.get("name", "") if name is not None else ""
        ports = {}
        for p in h.findall("ports/port"):
            if p.find("state").get("state") != "open":
                continue
            s = p.find("service")
            label = ""
            if s is not None:
                product = " ".join(filter(None, (s.get("product"), s.get("version"))))
                label = product or s.get("name", "")
                hostname = hostname or s.get("hostname", "")
            ports[int(p.get("portid"))] = label[:120]
        result[addr.get("addr")] = {"up": h.find("status").get("state") == "up",
                                    "hostname": hostname[:100], "ports": ports}
    return result


def discover(job, cidr):
    # fping: 1 = einzelne Ziele nicht erreichbar, 2 = Namen nicht aufgelöst
    out = _run(job, ["fping", "-a", "-q", "-r", "1", "-g", cidr], ok=(0, 1, 2))
    net = ipaddress.IPv4Network(cidr)
    alive = {ip for ip in out.split() if ipaddress.IPv4Address(ip) in net}
    # Geräte, die Ping verwerfen, über übliche TCP-Ports finden. Es zählt nur ein wirklich offener Port:
    # Eine Firewall, die ablehnt statt zu verwerfen (z. B. OPNsense "reject"), ließe sonst jede Adresse als
    # erreichbar erscheinen. Port 53 fehlt, weil DNS-Umleitungen für beliebige Adressen antworten.
    xml = _run(job, ["nmap", "-Pn", "-n", "-sT", "-T4", "--unprivileged", "--max-retries", "1",
                     "--max-scan-delay", "5ms", "--max-rtt-timeout", "300ms", "--min-hostgroup", "256",
                     "-p", "22,80,443,445,3389,8006,8080,8443,9443", "-oX", "-", cidr])
    alive |= {ip for ip, h in parse_nmap(xml).items() if h["ports"]}
    if net.prefixlen < 31:
        alive -= {str(net.network_address), str(net.broadcast_address)}
    return sorted(alive, key=ipaddress.IPv4Address)


def _work(job, network_id, cidr, profile, target):
    global _current
    try:
        alive = discover(job, cidr)
        found = {}
        # Ein ausdrücklich gewählter Host wird auch ohne Antwort auf die Suche auf Ports geprüft
        targets = [target] if target and profile != "hosts" else alive
        if targets:
            step = "löse Namen auf …" if profile == "hosts" else "prüfe Ports …"
            _detail(job, f"{target}: {step}" if target else f"{len(alive)} Hosts gefunden, {step}")
            args = ["nmap", "-Pn", "-R", "-T4", "--unprivileged", "-iL", "-", "-oX", "-"]
            if profile == "hosts":
                args += ["-sn"]
            else:
                args += ["-sT", "-sV", "--version-light", "--max-scan-delay", "5ms",
                         "-p", f"1-{PORT_LIMIT[profile]}"]
            found = parse_nmap(_run(job, args, "\n".join(targets)))
        if target and not alive and found.get(target, {}).get("ports"):
            alive = [target]
        with db.connect() as con:
            new = store(con, network_id, alive, found, PORT_LIMIT.get(profile, 0), target)
        if not target:
            detail = f"{len(alive)} Hosts erreichbar, {new} neu"
        elif not alive:
            detail = f"{target} ist nicht erreichbar"
        elif profile == "hosts":
            detail = f"{target} ist erreichbar"
        else:
            count = len(found.get(target, {}).get("ports", {}))
            detail = f"{target} ist erreichbar, {count} {'offener Port' if count == 1 else 'offene Ports'}"
        _finish(job, "done", detail)
    except Cancelled:
        _finish(job, "cancelled", "Abgebrochen, nichts übernommen")
    except Exception as e:  # der Scan-Thread darf nie still sterben
        print(f"Scan {job['id']} fehlgeschlagen: {e!r}", flush=True)
        _finish(job, "error", str(e)[:300])
    finally:
        with _lock:
            _current = None


def store(con, network_id, alive, found, port_limit, target=""):
    """Ergebnis übernehmen. Von Hand gepflegte Namen, Notizen und Ports bleiben immer erhalten."""
    now, new = db.now(), 0
    # Netz während des Scans gelöscht oder geändert? Dann passt das Ergebnis nicht mehr.
    row = con.execute("SELECT cidr FROM networks WHERE id=?", (network_id,)).fetchone()
    net = ipaddress.IPv4Network(row["cidr"]) if row and row["cidr"] else None
    if net is None or any(ipaddress.IPv4Address(ip) not in net for ip in alive):
        raise RuntimeError("Das Netz wurde während des Scans geändert")
    if not target:
        con.execute("UPDATE hosts SET online=0 WHERE network_id=?", (network_id,))
    elif not con.execute("UPDATE hosts SET online=0 WHERE network_id=? AND ip=?", (network_id, target)).rowcount:
        raise RuntimeError("Der Host wurde während des Scans geändert oder gelöscht")
    for ip in alive:
        info = found.get(ip, {"hostname": "", "ports": {}})
        host = con.execute("SELECT * FROM hosts WHERE ip=?", (ip,)).fetchone()
        if host is None:
            new += 1
            host_id = db.insert(con, "hosts", {"network_id": network_id, "ip": ip,
                                               "ip_num": int(ipaddress.IPv4Address(ip)),
                                               "hostname": info["hostname"], "online": 1, "last_seen": now})
        else:
            host_id = host["id"]
            db.update(con, "hosts", host_id, {"online": 1, "last_seen": now})
            if info["hostname"] and not host["hostname_manual"]:
                db.update(con, "hosts", host_id, {"hostname": info["hostname"]})
        if port_limit and ip in found:
            con.execute("DELETE FROM ports WHERE host_id=? AND manual=0 AND proto='tcp' AND port<=?",
                        (host_id, port_limit))
            for port, service in info["ports"].items():
                con.execute("INSERT OR IGNORE INTO ports VALUES (?,?,'tcp',?,0)", (host_id, port, service))
    return new


def _detail(job, text):
    with db.connect() as con:
        db.update(con, "scans", job["id"], {"detail": text})


def _finish(job, status, detail):
    with db.connect() as con:
        db.update(con, "scans", job["id"], {"status": status, "detail": detail, "finished": db.now()})
