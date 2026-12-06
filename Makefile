.PHONY: build build-local build-stager build-stager-embedded build-all build-preload test smoke clean tidy sizes verify

GO        ?= go
MODULE    := github.com/loudmumble/burrow/cmd/burrow/cmd
BINARY    := burrow
STAGER    := stager
BUILD_DIR := build
VERSION   ?= $(shell cat VERSION 2>/dev/null || echo v4.2.1)
LDFLAGS   := -s -w -X $(MODULE).version=$(VERSION)

PLATFORMS := linux/amd64 linux/arm64 windows/amd64 darwin/amd64 darwin/arm64

# Optional extra stager targets contributed by a local overlay (Makefile.local,
# untracked). Empty by default so the public build is fully self-contained.
EXTRA_STAGERS ?=

# Build all platform binaries (full burrow)
build:
	@mkdir -p $(BUILD_DIR)
	@for platform in $(PLATFORMS); do \
		GOOS=$${platform%/*}; \
		GOARCH=$${platform#*/}; \
		ext=""; \
		if [ "$$GOOS" = "windows" ]; then ext=".exe"; fi; \
		echo "Building $$GOOS/$$GOARCH..."; \
		GOOS=$$GOOS GOARCH=$$GOARCH CGO_ENABLED=0 $(GO) build \
			-trimpath -ldflags="$(LDFLAGS)" \
			-o $(BUILD_DIR)/$(BINARY)-$$GOOS-$$GOARCH$$ext . || exit 1; \
		echo "  -> $(BUILD_DIR)/$(BINARY)-$$GOOS-$$GOARCH$$ext"; \
	done
	@echo "All platforms built successfully."

# Build for current platform only
build-local:
	@mkdir -p $(BUILD_DIR)
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags="$(LDFLAGS)" -o $(BUILD_DIR)/$(BINARY) .
	@echo "Built: $(BUILD_DIR)/$(BINARY)"

# Build single platform: make build-linux-arm64
build-%:
	@mkdir -p $(BUILD_DIR)
	$(eval GOOS := $(word 1,$(subst -, ,$*)))
	$(eval GOARCH := $(word 2,$(subst -, ,$*)))
	$(eval EXT := $(if $(filter windows,$(GOOS)),.exe,))
	GOOS=$(GOOS) GOARCH=$(GOARCH) CGO_ENABLED=0 $(GO) build \
		-trimpath -ldflags="$(LDFLAGS)" \
		-o $(BUILD_DIR)/$(BINARY)-$(GOOS)-$(GOARCH)$(EXT) .
	@echo "Built: $(BUILD_DIR)/$(BINARY)-$(GOOS)-$(GOARCH)$(EXT)"

# Build stager for linux/amd64 + windows/amd64
build-stager:
	@mkdir -p $(BUILD_DIR)
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) build \
		-trimpath -ldflags="-s -w" -o $(BUILD_DIR)/$(STAGER)-linux-amd64 ./cmd/stager/
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 $(GO) build \
		-trimpath -ldflags="-s -w" -o $(BUILD_DIR)/$(STAGER)-windows-amd64.exe ./cmd/stager/
	@echo "Stager built (linux-amd64 + windows-amd64)."

# Minimal stager for IoT/embedded (ARM, MIPS)
build-stager-embedded:
	@mkdir -p $(BUILD_DIR)
	@for target in linux/arm linux/arm64 linux/mips linux/mipsle; do \
		GOOS=$${target%/*}; \
		GOARCH=$${target#*/}; \
		echo "  stager $$GOOS/$$GOARCH..."; \
		CGO_ENABLED=0 GOOS=$$GOOS GOARCH=$$GOARCH $(GO) build \
			-ldflags="-s -w" -trimpath \
			-o $(BUILD_DIR)/$(STAGER)-$$GOOS-$$GOARCH ./cmd/stager/ || exit 1; \
	done
	@echo "Embedded stagers built."

# Build LD_PRELOAD library for non-root proxifier (Linux only)
build-preload:
	@if [ "$(shell uname -s)" != "Linux" ]; then echo "preload library is Linux-only"; exit 1; fi
	@if ! command -v gcc >/dev/null 2>&1; then echo "ERROR: gcc is required to build the preload library"; exit 1; fi
	@mkdir -p $(BUILD_DIR)
	gcc -O2 -Wall -Wextra -Werror -pthread -fstack-protector-strong -D_FORTIFY_SOURCE=2 -shared -fPIC -Wl,-z,relro,-z,now -o $(BUILD_DIR)/burrow-preload.so contrib/preload.c -ldl
	@mkdir -p $(HOME)/.burrow
	@cp $(BUILD_DIR)/burrow-preload.so $(HOME)/.burrow/burrow-preload.so
	@echo "Built: $(BUILD_DIR)/burrow-preload.so (installed to ~/.burrow/)"

# Build everything: full burrow (all platforms) + stager
# (a local overlay may contribute more via EXTRA_STAGERS)
build-all:
	@mkdir -p $(BUILD_DIR)
	@echo "=== Full burrow (all platforms) ==="
	@for platform in $(PLATFORMS); do \
		GOOS=$${platform%/*}; \
		GOARCH=$${platform#*/}; \
		ext=""; \
		if [ "$$GOOS" = "windows" ]; then ext=".exe"; fi; \
		echo "  $$GOOS/$$GOARCH..."; \
		CGO_ENABLED=0 GOOS=$$GOOS GOARCH=$$GOARCH $(GO) build \
			-trimpath -ldflags="$(LDFLAGS)" \
			-o $(BUILD_DIR)/$(BINARY)-$$GOOS-$$GOARCH$$ext . || exit 1; \
	done
	@echo "=== Stager ==="
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) build \
		-trimpath -ldflags="-s -w" -o $(BUILD_DIR)/$(STAGER)-linux-amd64 ./cmd/stager/
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 $(GO) build \
		-trimpath -ldflags="-s -w" -o $(BUILD_DIR)/$(STAGER)-windows-amd64.exe ./cmd/stager/
	@$(if $(EXTRA_STAGERS),$(MAKE) --no-print-directory $(EXTRA_STAGERS))
	@echo "=== Done ==="
	$(MAKE) --no-print-directory sizes
	$(MAKE) --no-print-directory verify

# Print binary sizes
sizes:
	@echo ""
	@echo "Binary sizes:"
	@ls -lh $(BUILD_DIR)/ 2>/dev/null | grep -v '^total' | grep -v '^d' | awk '{printf "  %-45s %s\n", $$NF, $$5}' || true

# Verify all expected binaries exist
verify:
	@echo ""
	@echo "Verifying binaries..."
	@fail=0; \
	for bin in \
		$(BINARY)-linux-amd64 \
		$(BINARY)-linux-arm64 \
		$(BINARY)-windows-amd64.exe \
		$(BINARY)-darwin-amd64 \
		$(BINARY)-darwin-arm64 \
		$(STAGER)-linux-amd64 \
		$(STAGER)-windows-amd64.exe; \
	do \
		if [ -f $(BUILD_DIR)/$$bin ]; then \
			echo "  OK  $$bin"; \
		else \
			echo "  FAIL  $$bin  (MISSING)"; \
			fail=1; \
		fi; \
	done; \
	if [ $$fail -eq 1 ]; then \
		echo ""; \
		echo "ERROR: some binaries are missing. Check build output above."; \
		exit 1; \
	fi; \
	echo ""
	@echo "All 7 binaries verified."

test:
	$(GO) test ./...

# Smoke tests: build binary, start server, test WebUI+API actually work
smoke: build-local
	$(GO) test -v -run TestSmoke -timeout 30s .

clean:
	rm -rf $(BUILD_DIR)

tidy:
	$(GO) mod tidy

# Optional local overlay for build extras (untracked; see .gitignore).
-include Makefile.local
