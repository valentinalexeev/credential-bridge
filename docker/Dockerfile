FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates chromium chromium-driver fonts-liberation novnc \
    python3 python3-selenium websockify x11vnc xauth xvfb \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 10001 tester

COPY docker/requirements.txt /tmp/bridge-requirements.txt
RUN apt-get update && apt-get install -y --no-install-recommends python3-venv \
    && rm -rf /var/lib/apt/lists/* \
    && python3 -m venv --system-site-packages /opt/bridge \
    && /opt/bridge/bin/pip install --no-cache-dir -r /tmp/bridge-requirements.txt \
    && rm /tmp/bridge-requirements.txt

WORKDIR /app
COPY fixture fixture
COPY chrome-diagnostic chrome-diagnostic
COPY docker docker
COPY local-client local-client

ENV DISPLAY=:99 PYTHONDONTWRITEBYTECODE=1
USER tester
EXPOSE 6080
ENTRYPOINT ["/bin/bash", "/app/docker/start.sh"]
