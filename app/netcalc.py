"""Netzrechner: reine Berechnung, ohne Datenbank."""
import ipaddress

from .validate import Invalid

# Auswahlliste: (Präfix, Netzmaske), größte Präfixe zuerst
MASKS = [(p, str(ipaddress.IPv4Network((0, p)).netmask)) for p in range(32, -1, -1)]


def calculate(address, prefix):
    """Eckdaten des Netzes, in dem die Adresse liegt."""
    address = str(address or "").strip()
    try:
        ip = ipaddress.IPv4Address(address)
    except ValueError:
        raise Invalid(f"IP-Adresse: „{address[:40]}“ ist keine gültige IPv4-Adresse.") from None
    if str(prefix) not in {str(p) for p, _ in MASKS}:
        raise Invalid("Bitte eine Netzmaske aus der Liste wählen.")
    net = ipaddress.IPv4Network((ip, int(prefix)), strict=False)
    # /31 (Punkt-zu-Punkt, RFC 3021) und /32 haben weder Netz- noch Broadcast-Adresse
    edges = 2 if net.prefixlen < 31 else 0
    hosts = net.num_addresses - edges
    return {
        "cidr": str(net),
        "netmask": str(net.netmask),
        "wildcard": str(net.hostmask),
        "network": str(net.network_address),
        "first": str(net.network_address + (1 if edges else 0)),
        "last": str(net.broadcast_address - (1 if edges else 0)),
        "broadcast": str(net.broadcast_address) if edges else None,
        "addresses": f"{net.num_addresses:,}".replace(",", "."),
        "hosts": f"{hosts:,}".replace(",", "."),
    }
