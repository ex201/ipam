import ipaddress
import re
import time

import pytest

import app as ipam
from app import addressmap, auth, db, netcalc, scanner, validate

PW = "test-passwort-lokal"


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("IPAM_DATA", str(tmp_path))
    auth._fails.clear()
    application = ipam.create_app()
    db.set_admin("admin", PW)
    return application.test_client()


def post(c, url, page="/login", **data):
    html = c.get(page, base_url="https://localhost").text
    data["csrf"] = re.search(r'name="csrf" value="([^"]+)"', html)[1]
    return c.post(url, data=data, base_url="https://localhost")


def get(c, url):
    return c.get(url, base_url="https://localhost")


@pytest.fixture
def admin(client):
    assert post(client, "/login", username="admin", password=PW).status_code == 302
    return client


@pytest.fixture
def net(admin):
    post(admin, "/netze/neu", "/netze/neu", name="SRV", vlan="100", cidr="192.168.1.0/24", gateway="192.168.1.1")
    return admin


def test_every_route_needs_login(client):
    adapter = client.application.url_map.bind("localhost")
    for rule in client.application.url_map.iter_rules():
        if rule.endpoint in ("login", "static", "healthz"):
            continue
        url = adapter.build(rule.endpoint, {a: 1 for a in rule.arguments})
        if "GET" in rule.methods:
            r = get(client, url)
        else:
            r = post(client, url)
        assert r.status_code == 302 and r.location == "/login", rule


def test_csrf_required(net):
    r = net.post("/netze/1/loeschen", base_url="https://localhost")
    assert r.status_code == 400
    assert get(net, "/netze/1").status_code == 200


def test_csrf_missing_without_session(client):
    for value in ("-", ""):
        assert client.post("/login", data={"csrf": value}, base_url="https://localhost").status_code == 400


def test_lockout(client):
    for _ in range(5):
        assert "falsch" in post(client, "/login", username="admin", password="x").text
    assert "Zu viele" in post(client, "/login", username="admin", password=PW).text


def test_logout_and_password_change_kill_session(admin):
    cookie = admin.get_cookie("__Host-ipam").value
    post(admin, "/logout", "/")
    admin.set_cookie("__Host-ipam", cookie, secure=True)
    assert get(admin, "/").status_code == 302
    post(admin, "/login", username="admin", password=PW)
    assert get(admin, "/").status_code == 200
    db.set_admin("admin", PW + "2")
    assert get(admin, "/").status_code == 302


def test_cookie_and_headers(admin):
    r = get(admin, "/")
    assert "default-src 'none'" in r.headers["Content-Security-Policy"]
    assert r.headers["Cache-Control"] == "no-store"
    c = admin.get_cookie("__Host-ipam")
    assert c.secure and c.http_only and c.same_site == "Strict"


@pytest.mark.parametrize("data,text", [
    ({"name": "x", "cidr": "192.168.1.5/24"}, "Netzadresse"),
    ({"name": "x", "cidr": "192.168.1.128/25"}, "überschneidet"),
    ({"name": "x", "vlan": "5000"}, "4094"),
    ({"name": "x", "cidr": "10.0.0.0/28", "gateway": "10.0.1.1"}, "Gateway"),
    ({"name": "SRV"}, "vergeben"),
])
def test_network_validation(net, data, text):
    assert text in post(net, "/netze/neu", "/netze/neu", **data).text


def test_vlan_without_net(admin):
    r = post(admin, "/netze/neu", "/netze/neu", name="Clients", vlan="200")
    assert "kein IPv4-Netz" in get(admin, r.location).text


def test_host_crud_and_escaping(net):
    assert 'value="192.168.1.2"' in get(net, "/netze/1/hosts/neu").text
    post(net, "/netze/1/hosts/neu", "/netze/neu", ip="192.168.1.10", hostname="<script>x", ports="443 https\n53/udp dns")
    html = get(net, "/netze/1").text
    assert "&lt;script&gt;x" in html and "<script>x" not in html
    assert "53/udp" in html
    assert "schon eingetragen" in post(net, "/netze/1/hosts/neu", "/netze/neu", ip="192.168.1.10").text
    assert "keinem eingetragenen Netz" in post(net, "/netze/1/hosts/neu", "/netze/neu", ip="10.9.9.9").text
    assert "nicht verstanden" in post(net, "/netze/1/hosts/neu", "/netze/neu", ip="192.168.1.11", ports="70000").text
    post(net, "/hosts/1/loeschen", "/")
    assert get(net, "/hosts/1").status_code == 404


def test_scannable():
    assert validate.scannable("192.168.1.0/24")
    for cidr in ("8.8.8.0/24", "192.168.0.0/16", "172.32.0.0/24", None):
        assert not validate.scannable(cidr)


def ports_of(con, ip):
    return {(r["port"], r["proto"]): r["service"] for r in con.execute(
        "SELECT p.* FROM ports p JOIN hosts h ON h.id=p.host_id WHERE ip=?", (ip,))}


def test_scan_keeps_manual_data(net):
    post(net, "/netze/1/hosts/neu", "/netze/neu", ip="192.168.1.10", hostname="server01",
         ports="22 mein ssh\n53/udp dns", note="wichtig")
    found = {"192.168.1.10": {"hostname": "falsch.local", "ports": {22: "OpenSSH", 80: "http", 55000: "api"}},
             "192.168.1.20": {"hostname": "neu.local", "ports": {}}}
    with db.connect() as con:
        assert scanner.store(con, 1, list(found), found, 65535) == 1
        h = con.execute("SELECT * FROM hosts WHERE ip='192.168.1.10'").fetchone()
        assert (h["hostname"], h["note"], h["online"]) == ("server01", "wichtig", 1)
        assert ports_of(con, h["ip"]) == {(22, "tcp"): "mein ssh", (53, "udp"): "dns", (80, "tcp"): "http",
                                          (55000, "tcp"): "api"}
        # Zweiter Scan: 80 ist zu, 55000 liegt außerhalb des Bereichs, .20 ist aus
        scanner.store(con, 1, ["192.168.1.10"], {"192.168.1.10": {"hostname": "", "ports": {}}}, 10000)
        assert ports_of(con, h["ip"]) == {(22, "tcp"): "mein ssh", (53, "udp"): "dns", (55000, "tcp"): "api"}
        assert con.execute("SELECT online FROM hosts WHERE ip='192.168.1.20'").fetchone()[0] == 0


def test_edit_keeps_scan_ownership(net):
    with db.connect() as con:
        scanner.store(con, 1, ["192.168.1.20"], {"192.168.1.20": {"hostname": "a.local", "ports": {80: "http"}}}, 10000)
    post(net, "/hosts/1", "/hosts/1", ip="192.168.1.20", hostname="a.local", ports="80/tcp http", note="neu")
    with db.connect() as con:
        assert con.execute("SELECT hostname_manual FROM hosts").fetchone()[0] == 0
        assert con.execute("SELECT manual FROM ports").fetchone()[0] == 0


def test_parse_nmap():
    xml = """<nmaprun><host><status state="up"/><address addr="192.168.1.5" addrtype="ipv4"/>
    <hostnames><hostname name="nas" type="PTR"/></hostnames><ports>
    <port protocol="tcp" portid="22"><state state="closed"/></port>
    <port protocol="tcp" portid="80"><state state="open"/><service name="http" product="nginx" version="1.2"/></port>
    </ports></host></nmaprun>"""
    assert scanner.parse_nmap(xml) == {"192.168.1.5": {"up": True, "hostname": "nas", "ports": {80: "nginx 1.2"}}}


def test_rejected_connections_are_not_hosts(monkeypatch):
    """Lehnt eine Firewall gesperrte Verbindungen ab, das darf keine Phantom-Hosts erzeugen."""
    def host(ip, state):
        return (f'<host><status state="up"/><address addr="{ip}" addrtype="ipv4"/><ports>'
                f'<port protocol="tcp" portid="443"><state state="{state}"/></port></ports></host>')
    xml = f"<nmaprun>{host('10.0.0.2', 'closed')}{host('10.0.0.3', 'open')}{host('10.0.0.4', 'filtered')}</nmaprun>"
    monkeypatch.setattr(scanner, "_run", lambda job, args, **kw: "10.0.0.5\n" if args[0] == "fping" else xml)
    assert scanner.discover({}, "10.0.0.0/29") == ["10.0.0.3", "10.0.0.5"]


def wait():
    for _ in range(100):
        if not scanner.running():
            return
        time.sleep(.05)
    raise AssertionError("Scan endet nicht")


def test_one_scan_at_a_time_cancel_and_failure(net, monkeypatch):
    monkeypatch.setattr(scanner, "discover", lambda job, cidr: scanner._run(job, ["sleep", "30"]))
    post(net, "/netze/1/scan", "/", profile="hosts")
    assert get(net, "/netze/1/scan").json["status"] == "running"
    with pytest.raises(validate.Invalid):
        scanner.start(1, "hosts")
    time.sleep(.2)
    post(net, "/scan/abbrechen", "/", net_id=1)
    wait()
    assert get(net, "/netze/1/scan").json["status"] == "cancelled"
    monkeypatch.setattr(scanner, "discover", lambda job, cidr: scanner._run(job, ["false"]))
    post(net, "/netze/1/scan", "/", profile="hosts")
    wait()
    assert get(net, "/netze/1/scan").json["status"] == "error"


def test_scan_profile_is_checked(net):
    post(net, "/netze/1/scan", "/", profile="-oN /tmp/x")
    assert not scanner.running()
    assert get(net, "/netze/1/scan").json == {}


@pytest.mark.parametrize("ip,prefix,hosts,first,last,broadcast", [
    ("192.168.1.77", 24, "254", "192.168.1.1", "192.168.1.254", "192.168.1.255"),
    ("172.16.5.9", 20, "4.094", "172.16.0.1", "172.16.15.254", "172.16.15.255"),
    ("10.0.0.5", 30, "2", "10.0.0.5", "10.0.0.6", "10.0.0.7"),
    ("10.0.0.5", 31, "2", "10.0.0.4", "10.0.0.5", None),
    ("10.0.0.5", 32, "1", "10.0.0.5", "10.0.0.5", None),
    ("8.8.8.8", 0, "4.294.967.294", "0.0.0.1", "255.255.255.254", "255.255.255.255"),
])
def test_calculate(ip, prefix, hosts, first, last, broadcast):
    r = netcalc.calculate(ip, prefix)
    assert (r["hosts"], r["first"], r["last"], r["broadcast"]) == (hosts, first, last, broadcast)


def test_calculator_page(admin):
    html = get(admin, "/netzrechner").text
    assert "/24 – 255.255.255.0" in html and 'value="24" selected' in html and "Erster Host" not in html
    html = get(admin, "/netzrechner?ip=192.168.1.77&prefix=26").text
    assert "192.168.1.64/26" in html and "192.168.1.65" in html and 'value="26" selected' in html
    assert "keine gültige" in get(admin, "/netzrechner?ip=1.2.3&prefix=24").text
    assert "aus der Liste" in get(admin, "/netzrechner?ip=1.2.3.4&prefix=33").text


def test_dhcp_ranges(net):
    post(net, "/netze/1/bearbeiten", "/netze/1/bearbeiten", name="SRV", cidr="192.168.1.0/24", gateway="192.168.1.1",
         dhcp="192.168.1.200 - 192.168.1.210\n192.168.1.2-192.168.1.5")
    assert "192.168.1.2-192.168.1.5\n192.168.1.200-192.168.1.210" in get(net, "/netze/1").text
    assert "192.168.1.2-192.168.1.5" in get(net, "/").text
    # .1 ist Gateway, .2 bis .5 gehören dem DHCP-Server
    assert 'value="192.168.1.6"' in get(net, "/netze/1/hosts/neu").text
    for ip in ("192.168.1.3", "192.168.1.6"):
        post(net, "/netze/1/hosts/neu", "/netze/neu", ip=ip)
    assert get(net, "/hosts").text.count('class="tag"') == 1
    page = get(net, "/netze/1").text
    assert page.count('<tr class="lease">') == 1 and "Aus dem DHCP-Bereich" in page and "Feste Adressen" in page


@pytest.mark.parametrize("dhcp,text", [
    ("192.168.1.10", "nicht verstanden"),
    ("192.168.1.10-192.168.2.20", "liegt nicht in"),
    ("192.168.1.20-192.168.1.10", "hinter dem Ende"),
    ("192.168.1.10-192.168.1.20\n192.168.1.20-192.168.1.30", "überschneiden"),
])
def test_dhcp_validation(admin, dhcp, text):
    assert text in post(admin, "/netze/neu", "/netze/neu", name="x", cidr="192.168.1.0/24", dhcp=dhcp).text


def test_dhcp_needs_network(admin):
    assert "brauchen ein Netz" in post(admin, "/netze/neu", "/netze/neu", name="x", dhcp="10.0.0.1-10.0.0.2").text


def test_old_database_gets_dhcp_column(tmp_path, monkeypatch):
    monkeypatch.setenv("IPAM_DATA", str(tmp_path))
    with db.connect() as con:
        con.execute("CREATE TABLE networks (id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, vlan INTEGER, "
                    "cidr TEXT UNIQUE, gateway TEXT NOT NULL DEFAULT '', note TEXT NOT NULL DEFAULT '')")
        con.execute("INSERT INTO networks (name, cidr) VALUES ('alt', '10.0.0.0/24')")
    db.init()
    db.init()
    with db.connect() as con:
        assert tuple(con.execute("SELECT name, dhcp FROM networks").fetchone()) == ("alt", "")


def test_address_map():
    hosts = [{"id": 7, "ip_num": int(ipaddress.IPv4Address("10.0.0.10")), "hostname": "nas", "online": 0}]
    m = addressmap.build("10.0.0.0/24", "10.0.0.1", "10.0.0.100-10.0.0.199", hosts)
    # 256 Adressen ohne Netz, Broadcast, Gateway, 100 DHCP-Adressen und den Host
    assert m["free"] == 152 and len(m["cells"]) == 256 and len(m["rows"]) == 4
    states = [c["state"] for c in m["cells"]]
    assert states[0] == states[255] == "edge" and states[1] == "gateway"
    assert states[10] == "offline" and states[100] == "lease" and states[2] == "free"
    assert m["cells"][10]["title"] == "10.0.0.10: nas, offline"
    assert addressmap.build("10.0.0.0/16", "", "", [])["cells"] is None
    assert addressmap.build(None, "", "", []) is None


def wait_for_scan(c):
    for _ in range(100):
        if not scanner.running():
            return get(c, "/netze/1/scan").json
        time.sleep(0.05)
    raise AssertionError("Scan läuft noch")


def test_single_host_scan_leaves_others_alone(net, monkeypatch):
    with db.connect() as con:
        scanner.store(con, 1, ["192.168.1.10", "192.168.1.11"], {}, 0)
    calls = []

    def fake_run(job, args, stdin=None, ok=(0,)):
        calls.append((args, stdin))
        if args[0] == "fping":
            return ""  # antwortet nicht auf Ping
        if "-sV" not in args:
            return "<nmaprun/>"
        return ('<nmaprun><host><status state="up"/><address addr="192.168.1.10" addrtype="ipv4"/>'
                '<ports><port portid="1883"><state state="open"/><service name="mqtt"/></port></ports></host></nmaprun>')
    monkeypatch.setattr(scanner, "_run", fake_run)
    post(net, "/hosts/1/scan", "/hosts/1", profile="standard")
    assert wait_for_scan(net) == {"status": "done", "detail": "192.168.1.10 ist erreichbar, 1 offener Port"}
    assert calls[0][0][-1] == "192.168.1.10/32" and calls[-1][1] == "192.168.1.10"
    with db.connect() as con:
        assert [r["online"] for r in con.execute("SELECT online FROM hosts ORDER BY ip_num")] == [1, 1]
        assert [r["port"] for r in con.execute("SELECT port FROM ports WHERE host_id=1")] == [1883]
    assert "Letzter Scan dieses Hosts" in get(net, "/hosts/1").text
    assert "Noch nicht gescannt" in get(net, "/netze/1").text  # kein Netzscan


def test_single_host_scan_offline_and_login(net, monkeypatch):
    with db.connect() as con:
        scanner.store(con, 1, ["192.168.1.10", "192.168.1.11"], {}, 0)
    monkeypatch.setattr(scanner, "_run", lambda job, args, **kw: "" if args[0] == "fping" else "<nmaprun/>")
    post(net, "/hosts/1/scan", "/hosts/1", profile="hosts")
    assert wait_for_scan(net)["detail"] == "192.168.1.10 ist nicht erreichbar"
    with db.connect() as con:
        assert [r["online"] for r in con.execute("SELECT online FROM hosts ORDER BY ip_num")] == [0, 1]
    post(net, "/logout", "/")
    assert net.post("/hosts/1/scan", base_url="https://localhost").status_code in (302, 400)
    assert not scanner.running()


def test_old_database_gets_scan_target(tmp_path, monkeypatch):
    monkeypatch.setenv("IPAM_DATA", str(tmp_path))
    db.init()
    with db.connect() as con:
        con.execute("ALTER TABLE scans DROP COLUMN target")
    db.init()
    with db.connect() as con:
        assert "target" in {r["name"] for r in con.execute("PRAGMA table_info(scans)")}
