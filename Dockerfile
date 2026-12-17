FROM python:3.12-slim

WORKDIR /app
COPY pyproject.toml README.md ./
COPY server/ ./server/
COPY satellite/satellite.py ./satellite/satellite.py
RUN pip install --no-cache-dir . && \
    useradd --system --no-create-home --uid 10001 groundcontrol

ENV GC_HOST=0.0.0.0 \
    GC_SATELLITE_FILE=/app/satellite/satellite.py \
    PYTHONUNBUFFERED=1
USER 10001
EXPOSE 5467
ENTRYPOINT ["groundcontrol"]
