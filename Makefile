# BanWarden runs on Windows, Linux and macOS. This Makefile works on Linux
# and macOS (cross-compiles everything) and on Windows (GNU make with
# cmd.exe or sh).
#
#   make build       programs for Windows, Linux and macOS (x64 and arm64) into bin/
#   make release     the signed folder dist/update for "banwarden update" (Linux/macOS)
#   make installers  Windows setup exe and MSI, .deb packages and the macOS zip into
#                    dist/ (Linux only; needs nsis, wixl, dpkg-deb and zip)
#   make install     install or update BanWarden on this computer and restart its
#                    service (Windows asks for permission, Linux and macOS use sudo)
#   make test        gofmt check, vet and unit tests
#   make kill        stop BanWarden processes started from this folder
#   make clean       kill, then remove bin/, dist/ and test binaries

BIN     := bin
DIST    := dist
LDFLAGS := -s -w
GOBUILD := go build -trimpath -ldflags "$(LDFLAGS)"

TARGETS := windows-amd64 windows-arm64 linux-amd64 linux-arm64 darwin-amd64 darwin-arm64
BUILDS  := $(addprefix build-,$(TARGETS))

.PHONY: build $(BUILDS) installers release install unlock test fmt-check kill clean

build: $(BUILDS)

# Target-specific exports instead of "GOOS=windows go build", which cmd.exe
# does not understand. go build creates bin/ itself.
$(BUILDS): export CGO_ENABLED := 0
$(BUILDS): export GOOS = $(word 2,$(subst -, ,$@))
$(BUILDS): export GOARCH = $(word 3,$(subst -, ,$@))

build-windows-amd64: unlock
	$(GOBUILD) -o $(BIN)/banwarden.exe ./cmd/banwarden

build-windows-arm64:
	$(GOBUILD) -o $(BIN)/banwarden-arm64.exe ./cmd/banwarden

build-linux-amd64 build-linux-arm64 build-darwin-amd64 build-darwin-arm64:
	$(GOBUILD) -o $(BIN)/banwarden-$(GOOS)-$(GOARCH) ./cmd/banwarden

test: fmt-check
	go vet ./...
	go test ./...

ifeq ($(OS),Windows_NT)
# ---- Windows -------------------------------------------------------------
PS := powershell -NoProfile -ExecutionPolicy Bypass -Command

# Windows cannot overwrite the exe of a running service, but it can rename
# it. The old exe is moved aside, so a build never needs the service to be
# stopped; "make install" (or a double click on the new exe) then restarts
# the service with the new one.
unlock:
	@$(PS) "if (Test-Path $(BIN)/banwarden.exe) { Remove-Item $(BIN)/*.old-* -Force -ErrorAction SilentlyContinue; try { Remove-Item $(BIN)/banwarden.exe -Force -ErrorAction Stop } catch { Move-Item $(BIN)/banwarden.exe ('$(BIN)/banwarden.exe.old-' + (Get-Date).Ticks) -Force } }"

install: build-windows-amd64
	@$(PS) "& $(BIN)/banwarden.exe install; exit $$LASTEXITCODE"

installers:
	@echo The installers are built on Linux: run "make installers" there, or use the CI artifact.
	@exit 1

fmt-check:
	@$(PS) "$$f = gofmt -l .; if ($$f) { Write-Host 'gofmt needed:'; $$f; exit 1 }"

# Only processes whose exe lives in this folder are stopped, so an installed
# BanWarden service in Program Files is left alone.
kill:
	@$(PS) "$$p = @(Get-Process banwarden* -ErrorAction SilentlyContinue | Where-Object { $$_.Path -and $$_.Path.StartsWith((Get-Location).Path, 'OrdinalIgnoreCase') }); if ($$p) { $$p | Stop-Process -Force; 'stopped' } else { 'nothing running' }"

clean: kill
	@$(PS) "Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $(BIN), $(DIST), banwarden, banwarden-integration-test.exe, *.test; exit 0"

else
# ---- Linux / macOS -------------------------------------------------------
HOST_OS   := $(shell go env GOOS)
HOST_ARCH := $(shell go env GOARCH)

unlock:

install: build-$(HOST_OS)-$(HOST_ARCH)
	sudo install -m 755 $(BIN)/banwarden-$(HOST_OS)-$(HOST_ARCH) /usr/local/bin/banwarden
	sudo /usr/local/bin/banwarden install

installers:
	packaging/installer/build.sh
	packaging/linux/build-deb.sh
	packaging/macos/build-zip.sh

# The signed release folder that "banwarden update" installs from. The key
# that signs must be the one whose public half is cmd/banwarden/update.pub.
UPDATE_KEY ?= $(HOME)/.config/banwarden/update-key
release:
	mkdir -p $(DIST)/update
	@for t in $(TARGETS); do os=$${t%-*}; arch=$${t#*-}; ext=; [ $$os = windows ] && ext=.exe; \
		echo "build $$t"; CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch $(GOBUILD) -o $(DIST)/update/banwarden-$$t$$ext ./cmd/banwarden || exit 1; done
	go run ./cmd/banwarden update sign $(DIST)/update $(UPDATE_KEY)

fmt-check:
	@test -z "$$(gofmt -l .)" || { echo "gofmt needed:"; gofmt -l .; exit 1; }
	GOOS=windows GOARCH=amd64 go vet ./...
	GOOS=linux GOARCH=amd64 go vet ./...
	GOOS=darwin GOARCH=arm64 go vet ./...

# Only processes whose command line contains this folder are stopped.
# The [/] keeps pkill from matching the shell that runs this recipe.
kill:
	@pkill -f "[/]$(patsubst /%,%,$(CURDIR))/" 2>/dev/null && echo "stopped" || echo "nothing running"

clean: kill
	rm -rf $(BIN) $(DIST)
	rm -f banwarden banwarden-integration-test.exe *.test

endif
