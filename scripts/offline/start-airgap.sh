#!/bin/sh
# Starts the console in strict offline mode. Extra arguments go to `argus serve`.
set -eu
ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)

if [ -z "${ARGUS_OSV_DB:-}" ] && [ -f "$ROOT/offline-osv/osv.db" ]; then
    export ARGUS_OSV_DB="$ROOT/offline-osv/osv.db"
fi
if [ -z "${ARGUS_DECOMPILER_JAR:-}" ] && [ -f "$ROOT/tools/cfr/cfr.jar" ]; then
    export ARGUS_DECOMPILER_JAR="$ROOT/tools/cfr/cfr.jar"
fi
export ARGUS_DATA="${ARGUS_DATA:-$ROOT/data}"

exec "$ROOT/argus" --airgap serve --allow-path "${ARGUS_WORKSPACE:-$ROOT/workspace}" "$@"
