ARG PYTHON_VERSION=3.14
FROM python:${PYTHON_VERSION}-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app

# No .env and no key in the image: settings are given at run time.
COPY pyproject.toml README.md ./
COPY ssh_ai_honeypot ./ssh_ai_honeypot
RUN pip install --no-cache-dir ".[geoip,intel,director]" \
    && useradd --system --uid 10001 --no-create-home honeypot \
    && install -d -o honeypot -g honeypot -m 0700 /data /quarantine

USER honeypot
ENV HONEY_DB_PATH=/data/honeypot.db HONEY_HOSTKEY_DIR=/data/hostkeys HONEY_QUARANTINE_DIR=/quarantine
VOLUME /data
EXPOSE 2222
ENTRYPOINT ["ssh-ai-honeypot"]
CMD ["serve"]
