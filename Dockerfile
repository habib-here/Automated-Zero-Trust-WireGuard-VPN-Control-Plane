FROM python:3.14-slim AS base

# Force networking directories into the PATH so wg-quick can find 'ip' and 'iptables'
ENV PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

# Security: Don't run as root in production
RUN groupadd -r vpnctl && useradd -r -g vpnctl vpnctl

# Install all network tools in one clean layer
RUN apt-get update && \
    apt-get install -y --no-install-recommends sudo wireguard-tools iproute2 iptables curl && \
    apt-get clean && \
    rm -rf /var/lib/apt/lists/*

# Grant granular least-privilege access to the CORRECT user (vpnctl)
RUN echo "vpnctl ALL=(root) NOPASSWD: /usr/bin/wg, /usr/bin/wg-quick" > /etc/sudoers.d/vpnctl && \
    chmod 0440 /etc/sudoers.d/vpnctl

WORKDIR /app
ENV PYTHONPATH=/app

# Install Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code
COPY . .

# Create the directories the app writes to and assign ownership
RUN mkdir -p logs data && chown -R vpnctl:vpnctl /app

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
    CMD curl -f http://localhost:8000/health || exit 1

# Run as non-root user
USER vpnctl

CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000", "--log-level", "info"]
