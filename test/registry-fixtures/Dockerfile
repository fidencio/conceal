# SPDX-License-Identifier: Apache-2.0
ARG BASE_IMAGE
FROM ${BASE_IMAGE}
ARG FIXTURE_MARKER=conceal-registry-ok
RUN printf '%s\n' "$FIXTURE_MARKER" > /conceal-fixture.txt
USER 65532:65532
ENTRYPOINT ["/bin/cat", "/conceal-fixture.txt"]
