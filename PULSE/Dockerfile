# PULSE in a container (Docker in WSL or any Linux host).
# Data, logs and the browser state live in the volume mounted at /data.
# Behind a registry mirror or after a Docker Hub rate limit, e.g.:
#   PYTHON_IMAGE=public.ecr.aws/docker/library/python:3.12-slim docker compose build
ARG PYTHON_IMAGE=python:3.12-slim
FROM ${PYTHON_IMAGE}

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PULSE_DATA=/data \
    PULSE_BIND=0.0.0.0 \
    PULSE_NOTIFY=queue

RUN useradd --system --uid 10001 --home-dir /app --shell /usr/sbin/nologin pulse \
 && mkdir /data && chown pulse:pulse /data

WORKDIR /app
COPY --chmod=644 *.py *.json index.html login.html ./

USER pulse
VOLUME /data
EXPOSE 8765
HEALTHCHECK --interval=60s --timeout=5s --start-period=40s --retries=3 \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8765/health', timeout=4)"]
CMD ["python", "-B", "pulse.py", "--silent"]
