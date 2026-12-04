# Fortress as a container: put it in front of any web app (gateway mode) or run the demo app.
#   docker build -t fortres .
#   docker run -p 8000:8000 -e SERVER_SECRET=... -e ALLOWED_HOSTS=example.com \
#              -e UPSTREAM_URL=http://your-app:3000 fortres
# Serve it behind HTTPS (load balancer, Caddy, nginx, Cloudflare...). See README "Docker".
# Base image pinned by digest (a tag can be re-pointed; a digest can't). Dependabot proposes digest updates.
FROM python:3.15-slim@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    FORTRESS_DATA_DIR=/data \
    PORT=8000 \
    LIMIT_CONCURRENCY=200

# Unprivileged user; state lives in an owner-only folder outside the code.
RUN useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin fortress \
    && mkdir -m 700 /data && chown fortress:fortress /data

WORKDIR /app
COPY requirements.lock .
RUN pip install --no-compile --require-hashes --no-deps -r requirements.lock
COPY fortress_app.py .
COPY fortress/ fortress/
COPY LICENSE .

USER 10001
EXPOSE 8000
VOLUME ["/data"]

# TCP check only: an HTTP check would need a Host header from ALLOWED_HOSTS and would count against rate limits.
HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
    CMD ["python", "-c", "import os,socket; socket.create_connection(('127.0.0.1', int(os.environ['PORT'])), 2)"]

CMD ["sh", "-c", "exec uvicorn fortress_app:app --http fortress_app:GuardedH11Protocol --host 0.0.0.0 --port \"$PORT\" --no-proxy-headers --no-server-header --timeout-keep-alive 5 --limit-concurrency \"$LIMIT_CONCURRENCY\" --ws-max-size 1048576"]
