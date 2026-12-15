FROM ubuntu:24.04

ARG DEB

COPY ${DEB} /tmp/vulnmanager-enrichment.deb

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates /tmp/vulnmanager-enrichment.deb \
    && rm -rf /var/lib/apt/lists/* /tmp/vulnmanager-enrichment.deb

USER nobody

EXPOSE 8085

ENTRYPOINT ["/usr/bin/vulnmanager-enrichment"]
