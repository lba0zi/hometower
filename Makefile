# HomeTower unified entry points.
#
# The same targets are used locally and in CI:
#   make build              build the web console and both binaries
#   make test               run every check
#   make demo               start the demo console on a loopback address
#   make release            build the reproducible release artifacts into dist/
#   make pre-public-check   run the read only public release review
#   make clean              remove build and temporary output

GO ?= go
GOFMT ?= gofmt
PNPM ?= pnpm

BIN_DIR := bin
WEB_DIR := web
WEB_DIST := $(WEB_DIR)/dist
EMBED_DIR := internal/webui/assets
EMBED_OUTPUT := $(EMBED_DIR)/index.html $(EMBED_DIR)/favicon.svg $(EMBED_DIR)/assets
DEMO_DATA := testdata/demo-devices.json
EMBEDDED_DEMO_DATA := internal/demo/testdata/demo-devices.json
GOFMT_PATHS := cmd internal tests examples tools
DEMO_ADDR ?= 127.0.0.1:8080

# Release identity. VERSION is the release tag; the leading v is stripped for
# the semantic version the binaries report, and the tag itself becomes the
# stage, so --version always shows which release channel a binary came from.
VERSION ?= v0.1.0-preview
SEMVER := $(patsubst v%,%,$(VERSION))
DIST_DIR := dist
RELEASE_PLATFORMS := linux-amd64 linux-arm64 darwin-arm64 darwin-amd64 windows-amd64 windows-arm64
SBOM := $(DIST_DIR)/hometower-$(VERSION)-sbom.cdx.json
NOTICES := $(DIST_DIR)/THIRD_PARTY_NOTICES.txt
SOURCE_DATE_EPOCH ?= $(shell git log -1 --format=%ct 2>/dev/null || echo 0)
BUILD_DATE ?= $(shell date -u -d "@$(SOURCE_DATE_EPOCH)" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u +%Y-%m-%dT%H:%M:%SZ)
COMMIT ?= $(shell git rev-parse --short=12 HEAD 2>/dev/null || echo unknown)
BUILDINFO := github.com/lba0zi/hometower/internal/buildinfo
LDFLAGS := -s -w -X $(BUILDINFO).Version=$(SEMVER) -X $(BUILDINFO).Commit=$(COMMIT) -X $(BUILDINFO).BuildDate=$(BUILD_DATE) -X $(BUILDINFO).Stage=$(VERSION)

.DEFAULT_GOAL := build

.PHONY: build test demo clean distclean web-install web-build embed-web sync-demo-data fmt fmt-check vet go-test web-test acceptance licenses privacy-scan doc-links pre-public-check release demo-client help

build: web-build embed-web
	@mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 $(GO) build -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/hometowerd ./cmd/hometowerd
	CGO_ENABLED=0 $(GO) build -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/hometower-mcp ./cmd/hometower-mcp

web-install:
	cd $(WEB_DIR) && $(PNPM) install --frozen-lockfile

web-build: web-install
	cd $(WEB_DIR) && $(PNPM) run build

# The canonical demo fixture lives at the repository root; the package copy is
# what the binaries embed, so the two are kept identical here.
sync-demo-data:
	cp $(DEMO_DATA) $(EMBEDDED_DEMO_DATA)

embed-web: sync-demo-data
	rm -rf $(EMBED_OUTPUT)
	cp -R $(WEB_DIST)/. $(EMBED_DIR)/

test: fmt-check vet go-test web-test acceptance licenses privacy-scan doc-links

fmt:
	$(GOFMT) -w $(GOFMT_PATHS)

fmt-check:
	@out="$$($(GOFMT) -l $(GOFMT_PATHS))"; \
	if [ -n "$$out" ]; then \
		echo "gofmt is required for:"; \
		echo "$$out"; \
		exit 1; \
	fi

vet:
	$(GO) vet ./...

go-test:
	$(GO) test ./...

web-test: web-install
	cd $(WEB_DIR) && $(PNPM) run check:i18n
	cd $(WEB_DIR) && $(PNPM) run typecheck
	cd $(WEB_DIR) && $(PNPM) run build

acceptance:
	$(GO) test ./tests/... -count=1

licenses:
	bash tests/scripts/check-licenses.sh

privacy-scan:
	bash tests/scripts/privacy-scan.sh
	bash tests/scripts/privacy-scan.sh --selftest

doc-links:
	bash tests/scripts/check-doc-links.sh

pre-public-check:
	bash tests/scripts/pre-public-check.sh

# The one release entry point. The release workflow calls exactly this target,
# so a published artifact is built the same way a local one is. All six
# controller platforms are cross compiled with CGO_ENABLED=0 into deterministic
# tar.gz (Unix) or zip (Windows) archives, with one SBOM and one SHA256SUMS.
release: web-build embed-web
	rm -rf $(DIST_DIR)
	mkdir -p $(DIST_DIR)
	$(GO) run ./tools/gen-notices -out $(NOTICES)
	@set -eu; \
	for platform in $(RELEASE_PLATFORMS); do \
		os="$${platform%-*}"; \
		arch="$${platform#*-}"; \
		name="hometower-$(VERSION)-$$platform"; \
		dir="$(DIST_DIR)/$$name"; \
		mkdir -p "$$dir"; \
		exe=""; \
		if [ "$$os" = "windows" ]; then exe=".exe"; fi; \
		echo "release: building $$name"; \
		CGO_ENABLED=0 GOOS="$$os" GOARCH="$$arch" $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o "$$dir/hometowerd$$exe" ./cmd/hometowerd; \
		CGO_ENABLED=0 GOOS="$$os" GOARCH="$$arch" $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o "$$dir/hometower-mcp$$exe" ./cmd/hometower-mcp; \
		cp LICENSE NOTICE $(NOTICES) README.md README.zh-CN.md "$$dir/"; \
		mkdir -p "$$dir/docs/assets"; \
		cp docs/assets/hometower-lockup-*.svg "$$dir/docs/assets/"; \
		if [ "$$os" = "windows" ]; then \
			$(GO) run ./tools/make-zip -out "$(DIST_DIR)/$$name.zip" -epoch "$(SOURCE_DATE_EPOCH)" "$$dir"; \
		else \
			tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$(SOURCE_DATE_EPOCH)" -C $(DIST_DIR) -cf - "$$name" | gzip -n -9 > "$(DIST_DIR)/$$name.tar.gz"; \
		fi; \
		rm -rf "$$dir"; \
	done
	$(GO) run ./tools/gen-sbom -name hometower -version $(SEMVER) -timestamp $(BUILD_DATE) -check -out $(SBOM)
	cd $(DIST_DIR) && LC_ALL=C sha256sum \
		hometower-$(VERSION)-darwin-amd64.tar.gz \
		hometower-$(VERSION)-darwin-arm64.tar.gz \
		hometower-$(VERSION)-linux-amd64.tar.gz \
		hometower-$(VERSION)-linux-arm64.tar.gz \
		hometower-$(VERSION)-sbom.cdx.json \
		hometower-$(VERSION)-windows-amd64.zip \
		hometower-$(VERSION)-windows-arm64.zip > SHA256SUMS
	cd $(DIST_DIR) && sha256sum --check SHA256SUMS
	@echo "release: $(DIST_DIR)/hometower-$(VERSION)-{linux-amd64,linux-arm64,darwin-arm64,darwin-amd64,windows-amd64,windows-arm64}.{tar.gz,zip}"

# HOMETOWER_ADDR from the environment overrides the default demo address.
demo: build
	$(BIN_DIR)/hometowerd --mode demo --addr $(or $(HOMETOWER_ADDR),$(DEMO_ADDR))

demo-client: build
	$(GO) run ./examples/demo-client

clean:
	rm -rf $(BIN_DIR) $(DIST_DIR) $(WEB_DIST) $(EMBED_OUTPUT)
	rm -rf tests/.tmp

distclean: clean
	rm -rf $(WEB_DIR)/node_modules

help:
	@echo "make build              build the web console and both binaries"
	@echo "make test               run gofmt, vet, go test, web checks, acceptance, license check, privacy scan and doc link check"
	@echo "make demo               start the demo console on $(DEMO_ADDR) or HOMETOWER_ADDR"
	@echo "make demo-client        drive the MCP adapter through the first experience walkthrough"
	@echo "make release            build the release archives for all six platforms, the SBOM and SHA256SUMS into dist/"
	@echo "make pre-public-check   run the read only public release review"
	@echo "make clean              remove build, release and temporary output"
	@echo "make distclean          also remove node_modules"
