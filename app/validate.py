"""Prüfung aller Eingaben. Fehler werden als Invalid mit Text für die Oberfläche gemeldet."""
import ipaddress
import re

MAX_ADDRESSES = 1024  # größtes scanbares Netz: /22


class Invalid(ValueError):
    pass


def _text(data, key, limit, label):
    value = str(data.get(key) or "").strip()
    if len(value) > limit:
        raise Invalid(f"{label}: höchstens {limit} Zeichen.")
    if any(ord(c) < 32 and c not in "\r\n\t" for c in value):
        raise Invalid(f"{label} enthält unzulässige Zeichen.")
    return value


def _ipv4(value, label):
    try:
        return ipaddress.IPv4Address(value)
    except ValueError:
        raise Invalid(f"{label}: „{value}“ ist keine gültige IPv4-Adresse.") from None


def scannable(cidr):
    """Nur eigene, private Netze bis /22 – das Tool soll nie ins Internet scannen."""
    if not cidr:
        return False
    net = ipaddress.IPv4Network(cidr)
    return net.num_addresses <= MAX_ADDRESSES and any(
        net.subnet_of(ipaddress.IPv4Network(p)) for p in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


def dhcp_ranges(text, net):
    """Eine Zeile pro Bereich: '192.168.1.100-192.168.1.200'. Gibt die bereinigte Schreibweise zurück."""
    ranges = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        if net is None:
            raise Invalid("DHCP-Bereiche brauchen ein Netz.")
        parts = [p.strip() for p in line.replace("–", "-").split("-")]
        if len(parts) != 2:
            raise Invalid(f"DHCP-Bereich „{line[:40]}“ nicht verstanden. Beispiel: 192.168.1.100-192.168.1.200")
        start, end = (_ipv4(p, "DHCP-Bereich") for p in parts)
        if start not in net or end not in net:
            raise Invalid(f"DHCP-Bereich {start}-{end} liegt nicht in {net}.")
        if start > end:
            raise Invalid(f"DHCP-Bereich {start}-{end}: Der Anfang liegt hinter dem Ende.")
        ranges.append((start, end))
    ranges.sort()
    for (_, end), (start, _) in zip(ranges, ranges[1:]):
        if start <= end:
            raise Invalid(f"DHCP-Bereiche überschneiden sich bei {start}.")
    return "\n".join(f"{a}-{b}" for a, b in ranges)


def in_dhcp(ip_num, stored):
    """Liegt die Adresse (als Zahl) in einem der gespeicherten Bereiche?"""
    return any(int(ipaddress.IPv4Address(a)) <= ip_num <= int(ipaddress.IPv4Address(b))
               for a, b in (line.split("-") for line in stored.splitlines()))


def network(con, data, network_id=None, skip_overlap=False):
    name = _text(data, "name", 60, "Name")
    if not name:
        raise Invalid("Bitte einen Namen angeben.")
    vlan = _text(data, "vlan", 10, "VLAN") or None
    if vlan is not None:
        if not re.fullmatch(r"[0-9]{1,4}", vlan) or not 1 <= int(vlan) <= 4094:
            raise Invalid("VLAN: Bitte eine Zahl von 1 bis 4094 angeben oder leer lassen.")
        vlan = int(vlan)
    cidr = _text(data, "cidr", 20, "Netz") or None
    gateway = _text(data, "gateway", 15, "Gateway")
    net = None
    if cidr:
        try:
            if "/" not in cidr:
                raise ValueError
            net = ipaddress.IPv4Network(cidr)
        except ValueError:
            raise Invalid("Netz: Bitte als Netzadresse mit Präfix angeben, z. B. 192.168.1.0/24.") from None
        cidr = str(net)
    if gateway and (net is None or _ipv4(gateway, "Gateway") not in net):
        raise Invalid("Das Gateway liegt nicht in diesem Netz.")
    if not skip_overlap:
        for row in con.execute("SELECT id, name, cidr FROM networks"):
            if row["id"] == network_id:
                continue
            if row["name"] == name:
                raise Invalid(f"Der Name „{name}“ ist schon vergeben.")
            if net and row["cidr"] and net.overlaps(ipaddress.IPv4Network(row["cidr"])):
                raise Invalid(f"{cidr} überschneidet sich mit „{row['name']}“ ({row['cidr']}).")
    if network_id:
        for row in con.execute("SELECT ip FROM hosts WHERE network_id=?", (network_id,)):
            if net is None or ipaddress.IPv4Address(row["ip"]) not in net:
                raise Invalid(f"Host {row['ip']} würde nicht mehr in das Netz passen.")
    return {"name": name, "vlan": vlan, "cidr": cidr, "gateway": gateway,
            "note": _text(data, "note", 500, "Notiz"),
            "dhcp": dhcp_ranges(_text(data, "dhcp", 1000, "DHCP-Bereiche"), net)}


def find_network(con, ip):
    for row in con.execute("SELECT id, cidr FROM networks WHERE cidr IS NOT NULL"):
        if ip in ipaddress.IPv4Network(row["cidr"]):
            return row["id"]
    raise Invalid(f"{ip} liegt in keinem eingetragenen Netz. Lege zuerst das Netz an.")


def ports(text):
    """Eine Zeile pro Port: '443', '443 https' oder '53/udp dns'."""
    result = {}
    for line in str(text or "").splitlines():
        line = line.strip()
        if not line:
            continue
        m = re.fullmatch(r"([0-9]{1,5})(?:/(tcp|udp))?(?:\s+(.{1,120}))?", line, re.I)
        if not m or not 1 <= int(m[1]) <= 65535:
            raise Invalid(f"Port „{line[:40]}“ nicht verstanden. Beispiel: 443 https oder 53/udp dns.")
        result[int(m[1]), (m[2] or "tcp").lower()] = m[3] or ""
    if len(result) > 1000:
        raise Invalid("Höchstens 1000 Ports pro Host.")
    return result


def host(con, data, host_id=None):
    ip = _ipv4(_text(data, "ip", 15, "IP-Adresse"), "IP-Adresse")
    row = con.execute("SELECT id FROM hosts WHERE ip=?", (str(ip),)).fetchone()
    if row and row["id"] != host_id:
        raise Invalid(f"{ip} ist schon eingetragen.")
    hostname = _text(data, "hostname", 100, "Hostname")
    return ({"network_id": find_network(con, ip), "ip": str(ip), "ip_num": int(ip), "hostname": hostname,
             "note": _text(data, "note", 500, "Notiz"), "hostname_manual": int(bool(hostname))},
            ports(data.get("ports")))
