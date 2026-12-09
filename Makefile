# BanWarden is a Windows program. This Makefile works on Linux (cross-compile)
# and on Windows (GNU make with cmd.exe or sh).
#
#   make build       exes for x64 and arm64 into bin/
#   make installers  EXE installer and MSI into dist/ (Linux only; needs nsis and wixl)
#   make test        gofmt check, vet and unit tests
#   make kill        stop BanWarden processes started from this folder
#   make clean       kill, then remove bin/, dist/ and test binaries

BIN     := bin
DIST    := dist
LDFLAGS := -s -w
GOBUILD := go build -trimpath -ldflags "$(LDFLAGS)"

.PHONY: build build-amd64 build-arm64 installers test fmt-check kill clean

# Target-specific exports instead of "GOOS=windows go build", which cmd.exe
# does not understand. go build creates bin/ itself.
build-amd64 build-arm64: export GOOS := windows
build-amd64: export GOARCH := amd64
build-arm64: export GOARCH := arm64

build: build-amd64 build-arm64

build-amd64:
	$(GOBUILD) -o $(BIN)/banwarden.exe .

build-arm64:
	$(GOBUILD) -o $(BIN)/banwarden-arm64.exe .

test: fmt-check
	go vet ./...
	go test ./...

ifeq ($(OS),Windows_NT)
# ---- Windows -------------------------------------------------------------
PS := powershell -NoProfile -ExecutionPolicy Bypass -Command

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
installers:
	packaging/installer/build.sh

fmt-check:
	@test -z "$$(gofmt -l .)" || { echo "gofmt needed:"; gofmt -l .; exit 1; }
	GOOS=windows GOARCH=amd64 go vet ./...

# Only processes whose command line contains this folder are stopped.
# The [/] keeps pkill from matching the shell that runs this recipe.
kill:
	@pkill -f "[/]$(patsubst /%,%,$(CURDIR))/" 2>/dev/null && echo "stopped" || echo "nothing running"

clean: kill
	rm -rf $(BIN) $(DIST)
	rm -f banwarden banwarden-integration-test.exe *.test

endif
