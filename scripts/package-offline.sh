#!/usr/bin/env bash
# Builds an air-gapped release bundle: dist/argus-<version>-<target>-airgap.{tar.gz,zip}
set -euo pipefail

usage() {
    cat <<'EOF'
Usage: scripts/package-offline.sh [options]
  --target TRIPLE   Rust target (default: this machine)
  --binary FILE     package an already built argus binary instead of building
  --osv-db FILE     offline vulnerability database, stored as offline-osv/osv.db
  --cfr FILE        CFR (or Vineflower) jar, stored as tools/cfr/cfr.jar
  --out DIR         output directory (default: dist)
EOF
}

target='' binary='' osv='' cfr='' out=''
while [ $# -gt 0 ]; do
    case $1 in
        --target | --binary | --osv-db | --cfr | --out)
            [ $# -ge 2 ] || { echo "$1 needs a value" >&2; exit 2; }
            case $1 in
                --target) target=$2 ;;
                --binary) binary=$2 ;;
                --osv-db) osv=$2 ;;
                --cfr) cfr=$2 ;;
                --out) out=$2 ;;
            esac
            shift 2
            ;;
        -h | --help) usage; exit 0 ;;
        *) usage >&2; exit 2 ;;
    esac
done
for file in "$binary" "$osv" "$cfr"; do
    [ -z "$file" ] || [ -f "$file" ] || { echo "no such file: $file" >&2; exit 2; }
done
absolute() { [ -z "$1" ] || echo "$(cd -- "$(dirname -- "$1")" && pwd)/$(basename -- "$1")"; }
binary=$(absolute "$binary")
osv=$(absolute "$osv")
cfr=$(absolute "$cfr")
[ -z "$out" ] || { mkdir -p "$out" && out=$(cd -- "$out" && pwd); }

root=$(cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"
out=${out:-$root/dist}
[ -n "$target" ] || target=$(rustc -vV | sed -n 's/^host: //p')
version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n 1)
exe=''
case $target in *windows*) exe=.exe ;; esac

if [ -z "$binary" ]; then
    (cd web && npm ci && npm run build)
    cargo build --release --locked -p argus --target "$target"
    binary=${CARGO_TARGET_DIR:-$root/target}/$target/release/argus$exe
fi

name=argus-$version-$target-airgap
mkdir -p "$out"
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
bundle=$stage/$name
mkdir -p "$bundle/offline-osv" "$bundle/tools/cfr" "$bundle/workspace"

cp "$binary" "$bundle/argus$exe"
chmod 755 "$bundle/argus$exe"
cp scripts/offline/README.md "$bundle/README.md"
if [ -n "$exe" ]; then
    sed 's/\r$//; s/$/\r/' scripts/offline/start-airgap.bat >"$bundle/start-airgap.bat"
else
    cp scripts/offline/start-airgap.sh "$bundle/start-airgap.sh"
    chmod 755 "$bundle/start-airgap.sh"
fi
if [ -n "$osv" ]; then
    cp "$osv" "$bundle/offline-osv/osv.db"
else
    echo 'Put the database from "argus osv sync --output osv.db" here.' >"$bundle/offline-osv/README.txt"
fi
if [ -n "$cfr" ]; then
    cp "$cfr" "$bundle/tools/cfr/cfr.jar"
else
    echo 'Optional: put a CFR or Vineflower jar here as cfr.jar.' >"$bundle/tools/cfr/README.txt"
fi
echo 'Projects placed here can be scanned by local path.' >"$bundle/workspace/README.txt"

if command -v sha256sum >/dev/null; then sum=(sha256sum); else sum=(shasum -a 256); fi
(cd "$bundle" && find . -type f ! -name SHA256SUMS | sed 's|^\./||' | LC_ALL=C sort |
    while IFS= read -r file; do "${sum[@]}" "$file"; done | sed 's/ \*/  /' >SHA256SUMS)

if [ -n "$exe" ]; then
    archive=$name.zip
    rm -f "$out/$archive"
    if command -v zip >/dev/null; then
        (cd "$stage" && zip -qr "$out/$archive" "$name")
    else
        (cd "$stage" && 7z a -tzip -bd "$out/$archive" "$name" >/dev/null)
    fi
else
    archive=$name.tar.gz
    tar -C "$stage" -czf "$out/$archive" "$name"
fi
(cd "$out" && "${sum[@]}" "$archive" | sed 's/ \*/  /' >"$archive.sha256")
echo "$out/$archive"
