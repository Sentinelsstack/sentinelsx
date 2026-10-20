# SentinelsX container image.
#
# Build from the **repository root** (the package lives in ./sentinelsx):
#   docker build -f sentinelsx/Dockerfile -t sentinelsx .
# Run:
#   docker run --rm --cap-add NET_RAW -p 5000:5000 sentinelsx web --auth
#
# The image installs the package properly (``pip install .``) so the console
# script and the bundled web assets (templates/static) are available.

FROM python:3.11-slim

# System dependencies: libpcap for scapy raw-socket scans, gcc for packages
# that need compilation, and curl for the health check.
RUN apt-get update && apt-get install -y --no-install-recommends \
        libpcap0.8 \
        build-essential \
        libpcap-dev \
        curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/sentinelsx

# Install the package first (better layer caching).  Runtime state (database,
# vault, keys, logs, reports) is written to a volume so it survives restarts.
COPY pyproject.toml MANIFEST.in README.md ./
COPY sentinelsx ./sentinelsx
RUN pip install --no-cache-dir . \
    && mkdir -p /var/lib/sentinelsx/data /var/lib/sentinelsx/logs /var/lib/sentinelsx/reports \
    && useradd --create-home --shell /usr/sbin/nologin sentinelsx \
    && chown -R sentinelsx:sentinelsx /var/lib/sentinelsx

USER sentinelsx

# Writable runtime directory (database, vault, signing keys, audit log).
ENV SENTINELSX_DATA_DIR=/var/lib/sentinelsx
ENV PYTHONUNBUFFERED=1

VOLUME ["/var/lib/sentinelsx"]

# Raw-socket scans (SYN/ACK/UDP) need NET_RAW:
#   docker run --cap-add NET_RAW ...
EXPOSE 5000

# The CLI is the entry point; `docker run ... web` starts the console.
ENTRYPOINT ["sentinelsx"]
CMD ["--help"]
