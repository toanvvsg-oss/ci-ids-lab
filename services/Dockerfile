FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    ca-certificates \
    procps \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY common ./common
COPY ci_services ./ci_services
COPY egress_proxy ./egress_proxy
COPY ids_console ./ids_console
COPY runners /opt/runners
RUN chmod 755 /opt/runners/*.sh && mkdir -p /workspace && chmod 1777 /workspace

EXPOSE 8000 8001 3128 9000 4444 53/udp
