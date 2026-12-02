# Tools without an official container image, built from upstream sources at pinned versions:
# govulncheck, vexctl, cbomkit-theia. One image, built once and reused (tag ocx-extras:1);
# the binaries are on PATH and the image has no entrypoint, so a planner starts with the tool name.
#   docker build -f 01-ocx-tools/images/extras.Dockerfile -t ocx-extras:1 01-ocx-tools/images
FROM golang:1.27-alpine AS build
RUN apk add --no-cache git
ARG GOVULNCHECK=v1.10.0
ARG VEXCTL=v0.4.4
ARG THEIA=v1.1.2
ENV CGO_ENABLED=0 GOBIN=/out
RUN go install golang.org/x/vuln/cmd/govulncheck@${GOVULNCHECK} \
 && go install github.com/openvex/vexctl@${VEXCTL}
RUN git clone --depth 1 --branch ${THEIA} https://github.com/cbomkit/cbomkit-theia /src \
 && cd /src && go build -o /out/cbomkit-theia .

FROM alpine:3
RUN apk add --no-cache ca-certificates
COPY --from=build /out/ /usr/local/bin/
