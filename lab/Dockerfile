# Runtime image for host-built release binaries (glibc matches Ubuntu 24.04 build host).
# Reproducible full in-container build: see lab/Dockerfile.build.
FROM ubuntu:24.04
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl && rm -rf /var/lib/apt/lists/* \
 && useradd -r -u 10001 -m aegis && mkdir -p /var/lib/aegis /srv/aegis && chown aegis /var/lib/aegis /srv/aegis
COPY bin/ /usr/local/bin/
USER aegis
