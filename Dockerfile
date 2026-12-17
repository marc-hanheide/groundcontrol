FROM python:3.12-slim

WORKDIR /app
COPY pyproject.toml README.md ./
COPY server/ ./server/
COPY satellite/satellite.py ./satellite/satellite.py
RUN pip install --no-cache-dir . && \
    python -c "from groundcontrol.approver import ASSETS, STATIC; [(STATIC / name).read_bytes() for name, _ in ASSETS.values()]" && \
    useradd --system --no-create-home --uid 10001 groundcontrol && \
    mkdir -p /data && chown 10001 /data && chmod 700 /data

ENV GC_HOST=0.0.0.0 \
    GC_SATELLITE_FILE=/app/satellite/satellite.py \
    GC_CONFIG_DIR=/data \
    PYTHONUNBUFFERED=1
USER 10001
# /data keeps the web push (VAPID) key; mount a volume to keep it across container restarts
VOLUME /data
EXPOSE 5467
ENTRYPOINT ["groundcontrol"]
