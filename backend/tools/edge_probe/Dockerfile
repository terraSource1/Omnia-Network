# Omnia Edge Probe Dockerfile
FROM python:3.11-alpine

# Install ping, arp-scan, netcat for network diagnostics
RUN apk add --no-cache iputils iproute2 ca-certificates

WORKDIR /app

COPY omnia_probe.py .
RUN chmod +x omnia_probe.py

# Non-root user with raw net capabilities if needed, or host networking
ENV PYTHONUNBUFFERED=1

CMD ["python3", "/app/omnia_probe.py"]
