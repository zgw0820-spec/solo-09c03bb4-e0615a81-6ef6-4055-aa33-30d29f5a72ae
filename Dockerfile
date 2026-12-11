FROM python:3.11-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    H2C_HOST=0.0.0.0 \
    H2C_PORT=8080 \
    H2C_DATA_DIR=/data

WORKDIR /srv/app

# Standard-library-only application: no pip install step is required.
COPY app /srv/app

RUN mkdir -p /data/blobs /data/tmp /data/spool /data/uploads /data/exports /data/samples \
    && addgroup --system h2c \
    && adduser --system --ingroup h2c --home /srv/app h2c \
    && chown -R h2c:h2c /data /srv/app

USER h2c
EXPOSE 8080

HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 \
    CMD python -c "import json,urllib.request;assert json.load(urllib.request.urlopen('http://127.0.0.1:8080/api/health'))['status']=='alive'"

CMD ["python", "-I", "run.py"]
