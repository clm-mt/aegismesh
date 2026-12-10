# Runtime image for host-built release binaries (glibc matches Ubuntu 24.04 build host).
# Reproducible full in-container build: see lab/Dockerfile.build.
FROM ubuntu:24.04
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl && rm -rf /var/lib/apt/lists/* \
 && useradd -r -u 10001 -m keywitness && mkdir -p /var/lib/keywitness /srv/keywitness && chown keywitness /var/lib/keywitness /srv/keywitness
COPY bin/ /usr/local/bin/
USER keywitness
