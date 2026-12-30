FROM golang:1.23-alpine AS build

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
ARG BUNDLE_DIR=bundle
COPY ${BUNDLE_DIR} ./bundle
RUN chmod 0444 ./bundle/* \
    && mkdir -p /out/logs \
    && touch /out/logs/.keep \
    && CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/otterlydeceptive ./cmd/otterlydeceptive

FROM gcr.io/distroless/static-debian12:nonroot

LABEL org.opencontainers.image.licenses="AGPL-3.0-only"

COPY --from=build --chown=65532:65532 /out/otterlydeceptive /usr/local/bin/otterlydeceptive
COPY --chown=65532:65532 LICENSE THIRD_PARTY_NOTICES.md /usr/share/doc/otterly-deceptive/
COPY --chown=65532:65532 third_party /usr/share/doc/otterly-deceptive/third_party
COPY --from=build --chown=65532:65532 /src/bundle /bundle
COPY --from=build --chown=65532:65532 /out/logs /var/log/otterly

USER nonroot:nonroot
HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 CMD ["/usr/local/bin/otterlydeceptive", "healthcheck", "--bundle", "/bundle"]
ENTRYPOINT ["/usr/local/bin/otterlydeceptive"]
CMD ["serve", "--bundle", "/bundle"]
