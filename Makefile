# CGO is disabled throughout; set it here so plain `make test` works.
export CGO_ENABLED := 0

.PHONY: build test lint tidy e2e e2e-01 images image-multiarch

build:
	go build ./...

test:
	go test ./... -v

tidy:
	go mod tidy

lint:
	go vet ./...

# End-to-end suite against the offline image (vuln DBs baked in, no network needed for scans),
# built for the host's architecture. Tests run in parallel; -parallel caps concurrent scans.
e2e:
	docker build --target offline -t ocm-proofpack:e2e .
	OCM_PROOFPACK_IMAGE=ocm-proofpack:e2e go test -tags e2e -timeout 30m -parallel 4 ./tests/... -v

# Build linux/amd64 + linux/arm64. Multi-platform images can't be loaded into the local
# image store, so this only builds; add BUILDX_FLAGS=--push (with IMAGE=<registry>/<repo>:<tag>) to publish.
IMAGE ?= ocm-proofpack:dev
image-multiarch:
	docker buildx build --platform linux/amd64,linux/arm64 -t $(IMAGE) $(BUILDX_FLAGS) .

# Experiment 01: ocx. The tools without an official image (govulncheck, vexctl, cbomkit-theia) in one image, built once.
images:
	docker build -f 01-ocx-tools/images/extras.Dockerfile -t ocx-extras:1 01-ocx-tools/images

# Experiment 01 feature tests: the real upstream images through docker, against a local zot registry (needs docker and network).
e2e-01: images
	OCX_E2E=1 go test -count=1 -tags e2e -timeout 30m ./01-ocx-tools/tests/ -v
