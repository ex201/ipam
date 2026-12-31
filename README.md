# IPAM

Netze, VLANs, Hosts und belegte Ports verwalten und per nmap/fping scannen. Ein Container (Flask, SQLite), nur HTTPS.

## Screenshots

Alle Daten in den Bildern sind erfunden.

**Netze** mit VLAN, Gateway, DHCP-Bereichen, Belegungsstreifen und freien Adressen

![Übersicht der Netze](docs/screenshots/netze.png)

**Netz** mit Adresskarte, Scan, Hosts und belegten Ports

![Ein Netz mit seinen Hosts](docs/screenshots/netz.png)

**Alle Hosts**, Adressen aus DHCP-Bereichen sind markiert

![Liste aller Hosts](docs/screenshots/hosts.png)

**Netz bearbeiten**

![Formular zum Bearbeiten eines Netzes](docs/screenshots/netz-bearbeiten.png)

**Netzrechner**

![Netzrechner mit Ergebnis](docs/screenshots/netzrechner.png)

## Installation

Voraussetzung: Linux-Host mit Docker und Compose. In `docker-compose.yml` unter `IPAM_CERT_SAN` die IP-Adresse
und den Namen deines Hosts eintragen. Läuft der Host-Benutzer nicht mit UID 1000, auch `user:` anpassen.

    mkdir -m 700 data
    docker compose build
    docker compose run --rm ipam python manage.py set-password
    docker compose up -d

Danach `https://<IP-des-Hosts>:8090` öffnen. Das Zertifikat ist selbstsigniert, der Browser warnt beim ersten Aufruf.

Netze und Hosts lassen sich auch aus einer JSON-Datei übernehmen (vorhandene Einträge bleiben unverändert):

    cp import.example.json data/import.json
    docker compose run --rm ipam python manage.py import /data/import.json

Je Netz lassen sich **DHCP-Bereiche** eintragen. Adressen darin sind in den Listen markiert und werden
beim Eintragen neuer Hosts nicht vorgeschlagen.

Jedes Netz bis /22 zeigt eine **Adresskarte**: ein Feld je Adresse, farbig nach belegt, offline, Gateway, DHCP und frei.
Ein Klick auf ein belegtes Feld öffnet den Host.

Unter **Netzrechner** lassen sich zu IP-Adresse und Netzmaske Netzgröße, erster und letzter Host und Broadcast berechnen.

## Gut zu wissen

- **Passwort vergessen:** `set-password` erneut ausführen; alle Sitzungen werden dabei abgemeldet.
- **Login-Sperre:** 5 Fehlversuche je IP sperren 15 Minuten, ein Neustart des Containers hebt das auf.
  Hinter einem Reverse Proxy gilt die Sperre für alle gemeinsam, weil nur dessen IP sichtbar ist.
- **Sitzung:** endet nach 2 Stunden ohne Aktivität, spätestens nach 12 Stunden.
- **Scan:** nur private Netze bis /22 und nur TCP. UDP-Ports und MAC-Adressen bräuchten root im Container.
  Aus gerouteten Netzen sieht der Scan nur, was die Firewall vom Docker-Host aus durchlässt.
- **Einzelner Host:** In der Host-Ansicht prüft „Diesen Host scannen“ nur diese Adresse; die anderen Hosts bleiben unverändert.
- **Von Hand gepflegte** Namen, Notizen und Ports überschreibt ein Scan nie.
- **Sicherung:** `docker compose stop`, dann `data/` kopieren (Datenbank, Sitzungsschlüssel, Zertifikat).
- **Zertifikat:** 825 Tage gültig, wird beim Start erneuert, wenn weniger als 30 Tage bleiben.

## Tests

    python3 -m venv venv && venv/bin/pip install -r requirements.txt pytest && venv/bin/python -m pytest
