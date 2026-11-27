# syntax=docker/dockerfile:1
#
# CVE Watch image. Two stages: dependencies are installed into a throwaway
# virtualenv, and only the finished virtualenv is copied into the final image
# (no pip, no cache, no compiler in it).
#
# Alpine base: ijson ships musllinux wheels, so nothing has to be compiled
# despite its C extension.

ARG PYTHON_VERSION=3.12

# ----------------------------------------------------------------------- stage 1
FROM python:${PYTHON_VERSION}-alpine AS build

COPY requirements.txt /tmp/requirements.txt

# The pip cache is mounted (kept out of the image): rebuilds re-download nothing.
RUN --mount=type=cache,target=/root/.cache/pip \
    python -m venv /opt/venv && \
    /opt/venv/bin/pip install --upgrade pip && \
    /opt/venv/bin/pip install -r /tmp/requirements.txt

# ----------------------------------------------------------------------- stage 2
FROM python:${PYTHON_VERSION}-alpine

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PATH="/opt/venv/bin:$PATH" \
    VEILLE_HOST=0.0.0.0 \
    VEILLE_PORT=6060

COPY --from=build /opt/venv /opt/venv

WORKDIR /app
# The code is copied after the dependencies: a code change reinstalls nothing.
# Every module at the root: avoids forgetting a file when adding a feature.
# .dockerignore already excludes data/, .venv/ and __pycache__.
COPY *.py ./
COPY static ./static

# Runs unprivileged. data/ is owned by that user so the volume mounted over it
# inherits the right permissions.
RUN addgroup -S veille && adduser -S -G veille veille && \
    mkdir -p /app/data && chown -R veille:veille /app
USER veille

EXPOSE 6060

# wget comes from busybox: no extra package to install.
HEALTHCHECK --interval=60s --timeout=5s --start-period=30s --retries=3 \
    CMD wget -qO- "http://127.0.0.1:${VEILLE_PORT}/api/status" >/dev/null || exit 1

CMD ["python", "app.py"]
