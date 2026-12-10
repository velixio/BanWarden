# Sourced by the build scripts: sets $root and $version (argument 1, or the
# version constant in cmd/banwarden/main.go).
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
version="${1:-$(sed -n 's/^\tversion *= *"\(.*\)"$/\1/p' "$root/cmd/banwarden/main.go")}"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "version must look like 1.2.3, got '$version'" >&2; exit 1; }
