FROM ubuntu:24.04

ARG DEB

COPY ${DEB} /tmp/vulnmanager-portal.deb

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates /tmp/vulnmanager-portal.deb \
    && rm -rf /var/lib/apt/lists/* /tmp/vulnmanager-portal.deb

USER nobody

EXPOSE 8083

ENTRYPOINT ["/usr/bin/vulnmanager-portal"]
