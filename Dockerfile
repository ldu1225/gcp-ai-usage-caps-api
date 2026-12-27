# GCP AI Usage & Spend Caps API - Headless Container Image
#
# Build: docker build -t gcp-ai-usage-caps-api:local .
# Run:   docker run --rm -p 127.0.0.1:8080:8080 \
#          -e PROJECT_ID=my-project \
#          -e BOOTSTRAP_ADMIN_KEY=gcpai_bootstrap_change_me \
#          gcp-ai-usage-caps-api:local
#
# Base image pinned by digest (supply chain): the tag `python:3.12-slim` moves, the digest does not.
#   tag:    python:3.12-slim (multi-arch image index)
#   digest: read from mirror.gcr.io/library/python:3.12-slim on 2026-12-18
# To update (security patches of the base image arrive only when this line changes):
#   docker buildx imagetools inspect python:3.12-slim        # or: crane digest python:3.12-slim
#   -> replace the sha256 below with the printed index digest, rebuild, run scripts/test.sh, redeploy.
# Python packages (direct + transitive, including tzdata for full IANA/legacy timezone coverage) are pinned by
# exact version and SHA-256 hash in requirements-lock.txt and installed with `pip --require-hashes`.
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONPATH=/app/src \
    HOST=0.0.0.0 \
    PORT=8080

WORKDIR /app

COPY requirements-lock.txt /app/requirements-lock.txt
# Install hash-locked direct + transitive runtime dependencies (including tzdata so Python's zoneinfo
# resolves full IANA time zones and legacy aliases like US/Eastern, US/Pacific, ROK, Asia/Calcutta).
RUN pip install --no-cache-dir --require-hashes -r /app/requirements-lock.txt

RUN groupadd --system --gid 10001 app \
    && useradd --system --uid 10001 --gid 10001 --home-dir /app --no-create-home \
       --shell /usr/sbin/nologin app \
    && mkdir -p /app/data \
    && chown 10001:10001 /app/data \
    && chmod 0700 /app/data

COPY config.yaml /app/config.yaml
COPY openapi.yaml /app/openapi.yaml
COPY src/ /app/src/

USER 10001:10001

EXPOSE 8080

CMD ["python3", "-u", "src/server.py"]
