FROM php:8.3-cli-bookworm
RUN apt-get update && apt-get install -y --no-install-recommends python3 python3-venv libsqlite3-dev libsodium-dev && (php -m | grep -qx pdo_sqlite || docker-php-ext-install pdo_sqlite) && (php -m | grep -qx sodium || docker-php-ext-install sodium) && rm -rf /var/lib/apt/lists/*
WORKDIR /opt/seclens
COPY requirements.txt .
RUN python3 -m venv /opt/venv && /opt/venv/bin/pip install --no-cache-dir -r requirements.txt
COPY api api
COPY core core
RUN mkdir -p /var/lib/seclens && chown www-data:www-data /var/lib/seclens
USER www-data
ENV SECLENS_DATA_DIR=/var/lib/seclens SECLENS_PYTHON=/opt/venv/bin/python
CMD ["php","-S","127.0.0.1:8765","-t","api/public","api/public/index.php"]
