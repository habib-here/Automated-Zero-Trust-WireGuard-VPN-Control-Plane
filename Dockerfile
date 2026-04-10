# =============================================================================
# Dockerfile — Zero-Trust WireGuard VPN Control Plane
# Multi-stage build for minimal attack surface.
# =============================================================================

FROM python:3.11-slim AS base

# Security: Don't run as root in production
RUN groupadd -r vpnctl && useradd -r -g vpnctl vpnctl

# Install WireGuard tools
RUN apt-get update && \
    apt-get install -y --no-install-recommends wireguard-tools curl && \
    apt-get clean && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Set Python path so imports resolve correctly
ENV PYTHONPATH=/app

# Install Python dependencies first (Docker layer caching)
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code
COPY . .

# Create logs directory and set permissions
RUN mkdir -p logs && chown -R vpnctl:vpnctl /app

# Expose port
EXPOSE 8000

# Health check using curl (lighter than importing httpx)
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
    CMD curl -f http://localhost:8000/health || exit 1

# Run as non-root user
USER vpnctl

# Start the application
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000", "--log-level", "info"]
