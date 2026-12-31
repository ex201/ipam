import datetime
import ipaddress
import os
import secrets

from flask import Flask, abort, flash, g, jsonify, redirect, render_template, request, url_for

from . import addressmap, auth, db, netcalc, scanner, validate

HOST_SQL = """SELECT h.*, n.name AS network, n.vlan, n.dhcp FROM hosts h JOIN networks n ON n.id=h.network_id"""


def _secret_key():
    path = os.path.join(db.data_dir(), "secret.key")
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(secrets.token_hex(32))
    except FileExistsError:
        pass
    with open(path) as f:
        return f.read()


def _get(con, table, row_id):
    return con.execute(f"SELECT * FROM {table} WHERE id=?", (row_id,)).fetchone() or abort(404)


def _with_ports(con, hosts):
    ports = {}
    for p in con.execute("SELECT * FROM ports ORDER BY port, proto"):
        ports.setdefault(p["host_id"], []).append(p)
    return [dict(h, ports=ports.get(h["id"], []),
                 in_dhcp="dhcp" in h.keys() and validate.in_dhcp(h["ip_num"], h["dhcp"])) for h in hosts]


def _usable(cidr):
    net = ipaddress.IPv4Network(cidr)
    return net.num_addresses - (2 if net.prefixlen < 31 else 0)


def _next_free(con, net):
    if not net["cidr"]:
        return ""
    used = {r["ip_num"] for r in con.execute("SELECT ip_num FROM hosts WHERE network_id=?", (net["id"],))}
    if net["gateway"]:
        used.add(int(ipaddress.IPv4Address(net["gateway"])))
    return next((str(ip) for ip in ipaddress.IPv4Network(net["cidr"]).hosts()
                 if int(ip) not in used and not validate.in_dhcp(int(ip), net["dhcp"])), "")


def create_app():
    db.init()
    scanner.recover()
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=_secret_key(), MAX_CONTENT_LENGTH=256 * 1024,
        SESSION_COOKIE_NAME="__Host-ipam", SESSION_COOKIE_SECURE=True, SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict")
    app.before_request(auth.guard)
    app.jinja_env.globals.update(csrf_token=auth.csrf_token, profiles=scanner.PROFILES,
                                 host_profiles=scanner.HOST_PROFILES)

    @app.template_filter("when")
    def when(ts):
        return datetime.datetime.fromtimestamp(ts).strftime("%d.%m.%Y %H:%M") if ts else "–"

    @app.after_request
    def headers(resp):
        resp.headers["Content-Security-Policy"] = (
            "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self'; connect-src 'self'; "
            "form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        if request.endpoint != "static":
            resp.headers["Cache-Control"] = "no-store"
        return resp

    @app.errorhandler(400)
    @app.errorhandler(404)
    def error(e):
        g.setdefault("user", False)
        text = "Diese Seite gibt es nicht (mehr)." if e.code == 404 else e.description
        return render_template("error.html", text=text), e.code

    @app.get("/healthz")
    def healthz():
        return "ok"

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if g.user:
            return redirect(url_for("index"))
        message = None
        if request.method == "POST":
            message = auth.login(request.form.get("username", ""), request.form.get("password", ""))
            if message is None:
                return redirect(url_for("index"))
        with db.connect() as con:
            ready = con.execute("SELECT 1 FROM admin").fetchone()
        return render_template("login.html", message=message, ready=ready), 401 if message else 200

    @app.post("/logout")
    def logout():
        auth.logout()
        return redirect(url_for("login"))

    # ---- Netzrechner ----
    @app.get("/netzrechner")
    def calculator():
        ip, prefix = request.args.get("ip", ""), request.args.get("prefix", "24")
        result = message = None
        if ip:
            try:
                result = netcalc.calculate(ip, prefix)
            except validate.Invalid as e:
                message = str(e)
        return render_template("calculator.html", ip=ip, prefix=prefix, masks=netcalc.MASKS,
                               r=result, message=message)

    # ---- Netze ----
    @app.get("/")
    def index():
        with db.connect() as con:
            rows = con.execute(
                "SELECT n.*, (SELECT COUNT(*) FROM hosts WHERE network_id=n.id) AS hosts, "
                "(SELECT MAX(finished) FROM scans WHERE network_id=n.id AND status='done' AND target='') AS scanned "
                "FROM networks n ORDER BY n.vlan IS NULL, n.vlan, n.name").fetchall()
            nets = [dict(r, size=_usable(r["cidr"]) if r["cidr"] else 0,
                         map=addressmap.build(r["cidr"], r["gateway"], r["dhcp"], con.execute(
                             "SELECT * FROM hosts WHERE network_id=?", (r["id"],)).fetchall()))
                    for r in rows]
        return render_template("index.html", nets=nets)

    @app.route("/netze/neu", methods=["GET", "POST"], endpoint="network_new")
    @app.route("/netze/<int:net_id>/bearbeiten", methods=["GET", "POST"])
    def network_edit(net_id=None):
        with db.connect() as con:
            values = dict(_get(con, "networks", net_id)) if net_id else {}
            message = None
            if request.method == "POST":
                try:
                    clean = validate.network(con, request.form, net_id)
                    if net_id:
                        db.update(con, "networks", net_id, clean)
                    else:
                        net_id = db.insert(con, "networks", clean)
                    return redirect(url_for("network", net_id=net_id))
                except validate.Invalid as e:
                    message, values = str(e), request.form
            return render_template("network_form.html", net_id=net_id, v=values, message=message)

    @app.post("/netze/<int:net_id>/loeschen")
    def network_delete(net_id):
        with db.connect() as con:
            name = _get(con, "networks", net_id)["name"]
            con.execute("DELETE FROM networks WHERE id=?", (net_id,))
        flash(f"Netz „{name}“ mit allen Hosts gelöscht.")
        return redirect(url_for("index"))

    @app.get("/netze/<int:net_id>")
    def network(net_id):
        with db.connect() as con:
            net = _get(con, "networks", net_id)
            hosts = _with_ports(con, con.execute(HOST_SQL + " WHERE n.id=? ORDER BY ip_num", (net_id,)).fetchall())
            # Scans einzelner Hosts erscheinen hier nur, solange sie laufen
            scan = con.execute("SELECT * FROM scans WHERE network_id=? AND (target='' OR status='running') "
                               "ORDER BY id DESC LIMIT 1", (net_id,)).fetchone()
        return render_template("network.html", net=net, hosts=hosts, scan=scan, busy=scanner.running(),
                               map=addressmap.build(net["cidr"], net["gateway"], net["dhcp"], hosts),
                               scannable=validate.scannable(net["cidr"]))

    # ---- Hosts ----
    @app.get("/hosts")
    def hosts():
        with db.connect() as con:
            rows = _with_ports(con, con.execute(HOST_SQL + " ORDER BY ip_num").fetchall())
        return render_template("hosts.html", hosts=rows)

    @app.route("/netze/<int:net_id>/hosts/neu", methods=["GET", "POST"], endpoint="host_new")
    @app.route("/hosts/<int:host_id>", methods=["GET", "POST"])
    def host_edit(host_id=None, net_id=None):
        with db.connect() as con:
            if host_id:
                values = _with_ports(con, [_get(con, "hosts", host_id)])[0]
                values["ports"] = "\n".join(f"{p['port']}/{p['proto']} {p['service']}".strip()
                                            for p in values["ports"])
                net_id = values["network_id"]
            else:
                values = {"ip": _next_free(con, _get(con, "networks", net_id))}
            message = scan = None
            scannable = False
            if host_id:
                ip = _get(con, "hosts", host_id)["ip"]
                scannable = validate.scannable(f"{ip}/32")
                scan = con.execute("SELECT * FROM scans WHERE network_id=? AND target=? ORDER BY id DESC LIMIT 1",
                                   (net_id, ip)).fetchone()
            if request.method == "POST":
                try:
                    clean, ports = validate.host(con, request.form, host_id)
                    if host_id:
                        # Unveränderter Scan-Name darf weiter vom Scan aktualisiert werden
                        if clean["hostname"] == values["hostname"] and clean["ip"] == values["ip"]:
                            clean["hostname_manual"] = values["hostname_manual"]
                        db.update(con, "hosts", host_id, clean)
                    else:
                        host_id = db.insert(con, "hosts", clean)
                    db.save_manual_ports(con, host_id, ports)
                    return redirect(url_for("network", net_id=clean["network_id"]))
                except validate.Invalid as e:
                    message, values = str(e), request.form
            return render_template("host_form.html", host_id=host_id, net_id=net_id, v=values, message=message,
                                   scan=scan, scannable=scannable, busy=scanner.running())

    @app.post("/hosts/<int:host_id>/loeschen")
    def host_delete(host_id):
        with db.connect() as con:
            host = _get(con, "hosts", host_id)
            con.execute("DELETE FROM hosts WHERE id=?", (host_id,))
        flash(f"Host {host['ip']} gelöscht.")
        return redirect(url_for("network", net_id=host["network_id"]))

    # ---- Scans ----
    @app.post("/netze/<int:net_id>/scan")
    def scan_start(net_id):
        try:
            scanner.start(net_id, request.form.get("profile", ""))
        except validate.Invalid as e:
            flash(str(e))
        return redirect(url_for("network", net_id=net_id))

    @app.post("/hosts/<int:host_id>/scan")
    def host_scan(host_id):
        with db.connect() as con:
            host = _get(con, "hosts", host_id)
        try:
            scanner.start(host["network_id"], request.form.get("profile", ""), host["ip"])
        except validate.Invalid as e:
            flash(str(e))
        return redirect(url_for("host_edit", host_id=host_id))

    @app.post("/scan/abbrechen")
    def scan_cancel():
        scanner.cancel()
        host_id = request.form.get("host_id", 0, type=int)
        if host_id:
            return redirect(url_for("host_edit", host_id=host_id))
        return redirect(url_for("network", net_id=request.form.get("net_id", 0, type=int)))

    @app.get("/netze/<int:net_id>/scan")
    def scan_status(net_id):
        with db.connect() as con:
            row = con.execute("SELECT status, detail FROM scans WHERE network_id=? ORDER BY id DESC LIMIT 1",
                              (net_id,)).fetchone()
        return jsonify(dict(row) if row else {})

    return app
