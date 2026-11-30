# ClearSpeak Admin Server image (customer side). Built from the repository root:
#   docker build -f deploy/onprem/Dockerfile -t clearspeak/admin-server:<version> .
# The ClearSpeak Cloud (Super Admin) code is removed: a customer's server never holds it.
FROM python:3.11-slim
WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY licsrv ./licsrv
COPY migrations ./migrations
COPY alembic.ini .
RUN rm -rf licsrv/cloud scripts && useradd -r -u 10001 licsrv && mkdir /data && chown licsrv /data
USER licsrv
ENV LICSRV_MODE=onprem LICSRV_SERVER_KEY_FILE=/data/server.key LICSRV_DATA_DIR=/data/files
EXPOSE 8000
# TLS is terminated by Caddy in front of this container.
CMD ["sh", "-c", "alembic upgrade head && uvicorn licsrv.wsgi:app --host 0.0.0.0 --port 8000 --proxy-headers --forwarded-allow-ips '*'"]
