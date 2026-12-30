# One image for the Nightwatch Fly apps. Each app's fly.toml picks the
# subcommand. Render deploy/generated/ first. The build needs BuildKit for
# COPY --chmod.
#
# To update a base image, change its tag, then pin the new index digest from:
#   docker buildx imagetools inspect <image>:<tag>

FROM golang:1.26.1@sha256:cd78d88e00afadbedd272f977d375a6247455f3a4b1178f8ae8bbcb201743a8a AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
ARG VERSION=dev
# The build stage runs on the target platform, so Go needs no GOARCH.
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/nightwatch ./cmd/nightwatch

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/nightwatch /usr/local/bin/nightwatch
# Only the roles on Fly Machines read configs here. The Sprites get theirs
# from nightwatch setup. The configs hold no secrets, and the
# non-root user must read them whatever mode the build host gave them.
COPY --chmod=0444 deploy/generated/detector.json deploy/generated/evidence.json \
	deploy/generated/demo-app.json deploy/generated/demo-sync.json /etc/nightwatch/
# The demo's synthetic identities and releases. The evidence service reads
# them only when its config names fixtures_dir, and setup writes that key
# for the demo alone.
COPY --chmod=0444 fixtures/evidence/identities.json fixtures/evidence/deployments.json /etc/nightwatch/fixtures/evidence/
# A numeric user, because Fly gives a mounted volume to the image's user.
USER 65532:65532
CMD ["/usr/local/bin/nightwatch", "version"]
