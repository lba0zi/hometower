# HomeTower unified entry points.
#
# The same targets are used locally and in CI:
#   make build              build the web console and both binaries
#   make test               run the standard local checks
#   make demo               start the demo console on a loopback address
#   make release            build the reproducible release artifacts into dist/
#   make pre-public-check   run the read only public release review
#   make clean              remove build and temporary output

GO ?= go
GOFMT ?= gofmt
GOVULNCHECK := golang.org/x/vuln/cmd/govulncheck@v1.11.0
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

# Release identity is resolved from an explicit VERSION, an exact tag, or the
# development version. Pass the literal input through the environment.
ifneq ($(origin VERSION),undefined)
export HOMETOWER_VERSION_INPUT := $(value VERSION)
endif
RELEASE_SCRIPTS ?= tests/scripts
RELEASE_VERSION := bash "$(RELEASE_SCRIPTS)/release-version.sh"
ifdef RELEASE_TOOLS_DIR
GEN_SBOM := "$(RELEASE_TOOLS_DIR)/gen-sbom"
MAKE_ZIP := "$(RELEASE_TOOLS_DIR)/make-zip"
else
GEN_SBOM := $(GO) run ./tools/gen-sbom
MAKE_ZIP := $(GO) run ./tools/make-zip
endif
DIST_DIR := dist
RELEASE_PLATFORMS := linux-amd64 linux-arm64 darwin-arm64 darwin-amd64 windows-amd64 windows-arm64
NOTICES := $(DIST_DIR)/THIRD_PARTY_NOTICES.txt
SOURCE_DATE_EPOCH ?= $(shell git log -1 --format=%ct 2>/dev/null || echo 0)
BUILD_DATE ?= $(shell date -u -d "@$(SOURCE_DATE_EPOCH)" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u +%Y-%m-%dT%H:%M:%SZ)
COMMIT ?= $(shell git rev-parse --verify HEAD 2>/dev/null || echo unknown)
BUILDINFO := github.com/lba0zi/hometower/internal/buildinfo
LDFLAGS := -w -X $(BUILDINFO).Version=$$semver -X $(BUILDINFO).Commit=$(COMMIT) -X $(BUILDINFO).BuildDate=$(BUILD_DATE) -X $(BUILDINFO).Stage=$$version

.DEFAULT_GOAL := build

.PHONY: build test demo clean distclean web-install web-build embed-web sync-demo-data fmt fmt-check vet go-test web-test acceptance licenses privacy-scan doc-links pre-public-check release demo-client help print-version release-check race vet-cross pre-push coverage dependency-audit go-audit web-audit check-release-version

print-version:
	@$(RELEASE_VERSION) resolve

build: embed-web
	@set -eu; \
	version="$$($(RELEASE_VERSION) resolve)"; semver="$${version#v}"; \
	mkdir -p $(BIN_DIR); \
	CGO_ENABLED=0 $(GO) build -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/hometowerd ./cmd/hometowerd; \
	CGO_ENABLED=0 $(GO) build -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/hometower-mcp ./cmd/hometower-mcp

web-install:
	cd $(WEB_DIR) && $(PNPM) install --frozen-lockfile

web-build: web-install
	cd $(WEB_DIR) && $(PNPM) run build $(WEB_CONFIG_FLAGS)

# The canonical demo fixture lives at the repository root; the package copy is
# what the binaries embed, so the two are kept identical here.
sync-demo-data:
	cp $(DEMO_DATA) $(EMBEDDED_DEMO_DATA)

embed-web: web-build sync-demo-data
	rm -rf $(EMBED_OUTPUT)
	cp -R $(WEB_DIST)/. $(EMBED_DIR)/

test: web-test fmt-check vet go-test acceptance licenses privacy-scan doc-links check-release-version check-release-assets check-pre-push check-audit-wrapper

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
	$(GO) test ./... -count=1

race:
	$(GO) test -race -count=1 ./...

vet-cross:
	@set -eu; \
	for platform in $(RELEASE_PLATFORMS); do \
		echo "vet-cross: $$platform"; \
		CGO_ENABLED=0 GOOS="$${platform%-*}" GOARCH="$${platform#*-}" $(GO) vet ./...; \
	done

pre-push: race vet-cross

coverage:
	GO="$(GO)" bash tests/scripts/check-coverage.sh

dependency-audit: go-audit web-audit

go-audit:
	GO="$(GO)" bash "$(RELEASE_SCRIPTS)/check-go-advisories.sh" "$(GOVULNCHECK)" $(RELEASE_PLATFORMS)

web-audit: web-install
	cd $(WEB_DIR) && $(PNPM) audit --registry=https://registry.npmjs.org

web-test: web-build
	cd $(WEB_DIR) && $(PNPM) run check:i18n
	cd $(WEB_DIR) && $(PNPM) run typecheck
	cd $(WEB_DIR) && $(PNPM) run lint
	cd $(WEB_DIR) && $(PNPM) run test

acceptance:
	$(GO) test ./tests/... -count=1

licenses: web-build
	GO="$(GO)" bash tests/scripts/check-licenses.sh

privacy-scan:
	bash tests/scripts/privacy-scan.sh
	bash tests/scripts/privacy-scan.sh --selftest
	bash tests/scripts/privacy-scan.sh --history

check-release-version:
	bash tests/scripts/check-release-version.sh
	bash tests/scripts/check-tagged-privacy.sh

.PHONY: check-release-assets check-pre-push check-audit-wrapper
check-release-assets:
	bash tests/scripts/check-release-assets.sh

check-pre-push:
	bash tests/scripts/check-pre-push.sh

check-audit-wrapper:
	bash tests/scripts/check-audit-wrapper.sh

doc-links:
	bash tests/scripts/check-doc-links.sh
	bash tests/scripts/check-quickstart.sh

pre-public-check:
	bash tests/scripts/pre-public-check.sh

# The one release entry point. The release workflow calls exactly this target,
# so a published artifact is built the same way a local one is. All six
# controller platforms are cross compiled with CGO_ENABLED=0 into deterministic
# tar.gz (Unix) or zip (Windows) archives, with one SBOM and one SHA256SUMS.
release: SHELL := /bin/bash
release: embed-web
	@set -euo pipefail; \
	version="$$($(RELEASE_VERSION) resolve)"; semver="$${version#v}"; \
	sbom="hometower-$$version-sbom.cdx.json"; \
	rm -rf -- "$(DIST_DIR)"; \
	mkdir -p "$(DIST_DIR)"; \
	GO="$(GO)" $(GEN_SBOM) -name hometower -version "$$semver" -timestamp "$(BUILD_DATE)" -check -notice NOTICE $(NOTICE_FLAGS) -notices-out "$(NOTICES)" -out "$(DIST_DIR)/$$sbom"; \
	assets=(); \
	for platform in $(RELEASE_PLATFORMS); do \
		os="$${platform%-*}"; \
		arch="$${platform#*-}"; \
		name="hometower-$$version-$$platform"; \
		dir="$(DIST_DIR)/$$name"; \
		mkdir -p "$$dir"; \
		exe=""; \
		if [ "$$os" = "windows" ]; then exe=".exe"; fi; \
		echo "release: building $$name"; \
		CGO_ENABLED=0 GOOS="$$os" GOARCH="$$arch" $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o "$$dir/hometowerd$$exe" ./cmd/hometowerd; \
		CGO_ENABLED=0 GOOS="$$os" GOARCH="$$arch" $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o "$$dir/hometower-mcp$$exe" ./cmd/hometower-mcp; \
		cp LICENSE NOTICE "$(NOTICES)" README.md README.zh-CN.md "$$dir/"; \
		mkdir -p "$$dir/docs/assets"; \
		cp docs/assets/hometower-lockup-*.svg "$$dir/docs/assets/"; \
		if [ "$$os" = "windows" ]; then \
			assets+=("$$name.zip"); \
			$(MAKE_ZIP) -out "$(DIST_DIR)/$$name.zip" -epoch "$(SOURCE_DATE_EPOCH)" "$$dir"; \
		else \
			assets+=("$$name.tar.gz"); \
			tar --sort=name --mode=u=rwX,go=rX --owner=0 --group=0 --numeric-owner --mtime="@$(SOURCE_DATE_EPOCH)" -C "$(DIST_DIR)" -cf - "$$name" | gzip -n -9 > "$(DIST_DIR)/$$name.tar.gz"; \
		fi; \
		rm -rf "$$dir"; \
	done; \
	rm -- "$(NOTICES)"; \
	cd "$(DIST_DIR)"; \
	LC_ALL=C sha256sum "$${assets[@]}" "$$sbom" > SHA256SUMS; \
	sha256sum --check SHA256SUMS

release-check:
	HOMETOWER_DIST_DIR="$(abspath $(DIST_DIR))" HOMETOWER_EXPECTED_COMMIT="$${HOMETOWER_EXPECTED_COMMIT:-$$(git rev-parse --verify HEAD)}" $(GO) test ./tests/acceptance -run '^TestRelease' -count=1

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
	@echo "make test               run web checks, Go checks, acceptance, licenses, privacy, doc links and script self-tests"
	@echo "make demo               start the demo console on $(DEMO_ADDR) or HOMETOWER_ADDR"
	@echo "make demo-client        drive the MCP adapter through the first experience walkthrough"
	@echo "make release            build the release archives for all six platforms, the SBOM and SHA256SUMS into dist/"
	@echo "make pre-push           run race tests and vet all six release platforms"
	@echo "make coverage           check core package statement coverage"
	@echo "make dependency-audit   check Go and web dependency advisories"
	@echo "make pre-public-check   run the read only public release review"
	@echo "make clean              remove build, release and temporary output"
	@echo "make distclean          also remove node_modules"
