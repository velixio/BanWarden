# BanWarden is a Windows program that is cross-compiled on Linux.
#
#   make build       exes for x64 and arm64 into dist/
#   make installers  EXE installer and MSI into dist/ (needs nsis and wixl)
#   make test        gofmt check, vet and unit tests
#   make kill        stop BanWarden processes and builds started from this folder
#   make clean       kill, then remove dist/ and test binaries

DIST    := dist
LDFLAGS := -s -w
ROOT    := $(CURDIR)

.PHONY: build installers test kill clean

build:
	@mkdir -p $(DIST)
	GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o $(DIST)/banwarden.exe .
	GOOS=windows GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o $(DIST)/banwarden-arm64.exe .
	@ls -l $(DIST)/banwarden.exe $(DIST)/banwarden-arm64.exe

installers:
	packaging/installer/build.sh

test:
	@test -z "$$(gofmt -l .)" || { echo "gofmt needed:"; gofmt -l .; exit 1; }
	go vet ./...
	GOOS=windows GOARCH=amd64 go vet ./...
	go test ./...

# Only processes whose command line contains this folder are stopped.
# The [/] keeps pkill from matching the shell that runs this recipe.
kill:
	@pkill -f "[/]$(patsubst /%,%,$(ROOT))/" 2>/dev/null && echo "stopped" || echo "nothing running"

clean: kill
	rm -rf $(DIST)
	rm -f banwarden banwarden-integration-test.exe *.test
