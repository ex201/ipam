FROM python:3.14-alpine3.25
# fping trägt in Alpine eine Datei-Capability und startet damit unter cap_drop: ALL nicht.
# Kopieren entfernt sie; gepingt wird stattdessen über unprivilegierte ICMP-Sockets.
RUN apk add --no-cache nmap nmap-scripts fping openssl \
 && cp /usr/sbin/fping /tmp/fping && mv /tmp/fping /usr/sbin/fping && chmod 755 /usr/sbin/fping
WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app ./app
COPY manage.py gunicorn.conf.py ./
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 IPAM_DATA=/data
USER 1000:1000
EXPOSE 8443
CMD ["gunicorn", "app:create_app()"]
