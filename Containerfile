# API Security Testing Platform - backend image (Podman / OCI)
# BITS Pilani MTech Dissertation Project - Muskan Sabharwal (2024TM93561)
#
# Build:  podman build -t api-security-platform -f Containerfile .
# The base image is configurable (e.g. when Docker Hub is unreachable):
#   --build-arg PYTHON_IMAGE=mcr.microsoft.com/azurelinux/base/python:3.12
ARG PYTHON_IMAGE=docker.io/library/python:3.12-slim
FROM ${PYTHON_IMAGE}

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    APP_ENV=production \
    REPORTS_DIR=/app/reports

WORKDIR /app/backend

COPY backend/requirements.txt ./requirements.txt
RUN python3 -m pip install -r requirements.txt

COPY backend/app ./app
COPY backend/alembic.ini ./alembic.ini
COPY backend/migrations ./migrations

# Run as an unprivileged numeric UID (works on Debian and Azure Linux bases)
RUN mkdir -p /app/reports && chown -R 10001:0 /app && chmod -R g=u /app
USER 10001

EXPOSE 8000

# Python-based healthcheck: slim images have no curl
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD python3 -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health', timeout=4).status == 200 else 1)"

CMD ["python3", "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers"]
