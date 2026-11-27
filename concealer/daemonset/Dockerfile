# SPDX-License-Identifier: Apache-2.0
FROM ubuntu:24.04
RUN apt-get update \
    && apt-get install -y --no-install-recommends qemu-system-arm curl \
    && rm -rf /var/lib/apt/lists/*
COPY launch-concealer-fixture.sh /usr/local/bin/launch-concealer-fixture
ENTRYPOINT ["/usr/local/bin/launch-concealer-fixture"]
