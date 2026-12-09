FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates chromium chromium-driver fonts-liberation novnc \
    python3 python3-selenium websockify x11vnc xauth xvfb \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 10001 tester

WORKDIR /app
COPY fixture fixture
COPY chrome-diagnostic chrome-diagnostic
COPY docker docker
COPY local-client local-client

ENV DISPLAY=:99 PYTHONDONTWRITEBYTECODE=1
USER tester
EXPOSE 6080
ENTRYPOINT ["/bin/bash", "/app/docker/start.sh"]
