FROM python:3.13-slim@sha256:e48f59cdba69a3cbd9ed2cf0f348d90d45a8d350d98134cf1070bc106ee9ed90

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
WORKDIR /app
RUN apt-get update \
    && apt-get install -y --no-install-recommends iproute2 \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 sfc \
    && useradd --create-home --uid 10001 --gid 10001 sfc \
    && mkdir -p /results \
    && chown sfc:sfc /results
COPY common /app/common
COPY nf /app/nf
COPY link /app/link
CMD ["python", "-m", "link.gateway"]
