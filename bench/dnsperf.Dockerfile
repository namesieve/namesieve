FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979
RUN printf 'Types: deb\nURIs: http://snapshot.debian.org/archive/debian/20261220T000000Z\nSuites: trixie\nComponents: main\nCheck-Valid-Until: no\nSigned-By: /usr/share/keyrings/debian-archive-keyring.pgp\n' \
        > /etc/apt/sources.list.d/debian.sources \
    && apt-get update \
    && apt-get install -y --no-install-recommends dnsperf=2.14.0-5 \
    && rm -rf /var/lib/apt/lists/*
USER 1000:1000
HEALTHCHECK NONE
