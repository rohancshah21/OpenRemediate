FROM node:22-bookworm@sha256:a9d1a8d55c021ed343f07bf360b214da01a663c00e1ea1ab925e64b296611a31

COPY pins.env /opt/pins.env
RUN set -eu; . /opt/pins.env; \
    git init -q /opt/openremediate; \
    git -C /opt/openremediate fetch -q --depth=1 "$OPENREMEDIATE_URL" "$OPENREMEDIATE_REVISION"; \
    git -C /opt/openremediate checkout -q --detach "$OPENREMEDIATE_REVISION"; \
    git init -q /opt/fixture; \
    git -C /opt/fixture fetch -q --depth=1 "$SOURCE_URL" "$FIXTURE_REVISION"; \
    git -C /opt/fixture checkout -q --detach "$FIXTURE_REVISION"; \
    test "$(git -C /opt/fixture rev-parse HEAD)" = "$FIXTURE_REVISION"; \
    test "$(git -C /opt/openremediate rev-parse HEAD)" = "$OPENREMEDIATE_REVISION"

WORKDIR /opt/openremediate
