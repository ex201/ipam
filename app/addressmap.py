"""Adresskarte eines Netzes: welche Adresse ist belegt, offline, DHCP, Gateway oder frei.

Die Vorlagen zeichnen daraus SVG. Inline-Stile verbietet die Content-Security-Policy,
SVG-Attribute wie x und width sind erlaubt.
"""
import ipaddress

MAX_CELLS = 1024  # größere Netze (unter /22) bekommen keine Karte, nur den Streifen
STEP = 12         # Raster in SVG-Einheiten
LABEL = 48        # Platz für die Zeilenbeschriftung


def _ranges(stored):
    return [tuple(int(ipaddress.IPv4Address(p)) for p in line.split("-")) for line in stored.splitlines()]


def build(cidr, gateway, dhcp, hosts):
    """hosts: Zeilen mit ip_num, id, ip, hostname, online. Liefert None für VLANs ohne Netz."""
    if not cidr:
        return None
    net = ipaddress.IPv4Network(cidr)
    first, size = int(net.network_address), net.num_addresses
    edges = {first, first + size - 1} if net.prefixlen < 31 else set()
    gate = int(ipaddress.IPv4Address(gateway)) if gateway else None
    ranges = _ranges(dhcp)
    by_num = {h["ip_num"]: h for h in hosts}

    # Frei für eine feste Vergabe: nicht eingetragen, nicht Gateway, nicht im DHCP-Bereich
    taken = sorted(set(by_num) | ({gate} if gate is not None else set()) | edges)
    leased = sum(b - a + 1 for a, b in ranges)
    free = size - leased - sum(1 for n in taken if not any(a <= n <= b for a, b in ranges))

    def state(num):
        host = by_num.get(num)
        if host:
            return "offline" if host["online"] == 0 else "used"
        if num == gate:
            return "gateway"
        if num in edges:
            return "edge"
        return "lease" if any(a <= num <= b for a, b in ranges) else "free"

    strip = [("lease", a - first, b - a + 1) for a, b in ranges]
    mark = max(1, size / 160)  # auch einzelne Adressen sollen sichtbar bleiben
    strip += [(state(n), n - first, mark) for n in sorted(set(by_num) | ({gate} if gate is not None else set()))]

    result = {"size": size, "free": max(free, 0), "strip": strip, "cells": None}
    if size > MAX_CELLS:
        return result
    cols = min(size, 64 if size >= 128 else 32)
    cells = []
    for i in range(size):
        num, ip = first + i, str(ipaddress.IPv4Address(first + i))
        host, kind = by_num.get(num), state(num)
        what = {"gateway": "Gateway", "edge": "Netzadresse" if i == 0 else "Broadcast",
                "lease": "DHCP-Bereich", "free": "frei"}.get(kind)
        if host:
            what = (host["hostname"] or "ohne Namen") + (", offline" if kind == "offline" else "")
        cells.append({"x": LABEL + i % cols * STEP, "y": i // cols * STEP, "state": kind,
                      "title": f"{ip}: {what}", "host_id": host["id"] if host else None})
    short = (lambda ip: "." + ip.split(".")[3]) if net.prefixlen >= 24 else (lambda ip: ".".join(ip.split(".")[2:]))
    rows = [{"y": r * STEP + 8, "text": short(str(ipaddress.IPv4Address(first + r * cols)))}
            for r in range((size + cols - 1) // cols)]
    result.update(cells=cells, rows=rows, width=LABEL + cols * STEP - 2, height=len(rows) * STEP - 2)
    return result
