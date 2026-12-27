import re
import time

import pytest

import app as ipam
from app import auth, db, scanner, validate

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
