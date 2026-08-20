FROM python:3.10-slim

# System dependencies: libpcap for scapy raw-socket scans, gcc for any
# packages that need compilation, and curl for health checks.
RUN apt-get update && apt-get install -y --no-install-recommends \
        libpcap0.8 \
        build-essential \
        libpcap-dev \
        curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/sentinelsx

# Install Python dependencies first (better layer caching).
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

# Copy the SentinelsX package.
COPY . .

# Non-root user for the container.
RUN useradd --create-home --shell /usr/sbin/nologin sentinelsx \
    && mkdir -p /opt/sentinelsx/data /opt/sentinelsx/logs /opt/sentinelsx/reports \
    && chown -R sentinelsx:sentinelsx /opt/sentinelsx

USER sentinelsx

ENV PYTHONPATH=/opt

# Run the CLI help by default; use docker run ... <command> for real work.
ENTRYPOINT ["python", "-m", "sentinelsx.cli.main"]
CMD ["--help"]
