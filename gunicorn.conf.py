import os
import subprocess

# Genau ein Prozess: Scan-Thread und Login-Sperre leben im Speicher.
workers = 1
worker_class = "gthread"
threads = 8
bind = os.environ.get("IPAM_BIND", "0.0.0.0:8443")
worker_tmp_dir = "/tmp"
control_socket_disable = True

_tls = os.path.join(os.environ.get("IPAM_DATA", "/data"), "tls")
certfile = os.path.join(_tls, "cert.pem")
keyfile = os.path.join(_tls, "key.pem")


def _ensure_certificate():
    """Selbstsigniertes Zertifikat anlegen; erneuern, wenn es in 30 Tagen abläuft."""
    if os.path.exists(keyfile) and subprocess.run(
        ["openssl", "x509", "-checkend", "2592000", "-noout", "-in", certfile],
        capture_output=True,
    ).returncode == 0:
        return
    os.makedirs(_tls, mode=0o700, exist_ok=True)
    old = os.umask(0o077)
    try:
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
             "-nodes", "-days", "825", "-subj", "/CN=ipam", "-keyout", keyfile, "-out", certfile,
             "-addext", "subjectAltName=" + os.environ.get("IPAM_CERT_SAN", "DNS:localhost,IP:127.0.0.1"),
             "-addext", "extendedKeyUsage=serverAuth"],
            check=True, capture_output=True,
        )
    finally:
        os.umask(old)


_ensure_certificate()
