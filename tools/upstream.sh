#!/bin/bash
# Runs mediasoup's own Node test suite against a worker binary and prints what passed.
# Usage: tools/upstream.sh [-w worker] [-t name pattern] [test file pattern]
# MEDIASOUP_SRC is a mediasoup checkout; it is copied to build/upstream, never changed. Delete the
# copy to switch to another version.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
worker=$root/build/bloodsoup-worker
name=()
while getopts w:t: o; do case $o in w) worker=$(realpath "$OPTARG") ;; t) name=(-t "$OPTARG") ;; *) exit 2 ;; esac; done
shift $((OPTIND - 1))
dir=$root/build/upstream
if [ ! -d "$dir/node_modules" ]; then
    src=${MEDIASOUP_SRC:?set MEDIASOUP_SRC to a mediasoup checkout}
    [ -d "$src/node/src/fbs" ] || { echo "run npm run flatc:node in $src first" >&2; exit 1; }
    mkdir -p "$dir"
    cp -r "$src"/{node,package.json,package-lock.json,tsconfig.json,jest.config.mjs} "$dir"
    (cd "$dir" && npm ci --ignore-scripts --no-audit --no-fund)
fi
cd "$dir"
out=$(mktemp)
trap 'rm -f "$out"' EXIT
MEDIASOUP_WORKER_BIN=$worker timeout 600 npx jest --json --outputFile="$out" --testTimeout=8000 --forceExit "${name[@]}" "$@" >/dev/null 2>&1 || true
node -e '
const r = require("node:fs").readFileSync(process.argv[1], "utf8"), j = JSON.parse(r);
for (const f of j.testResults) {
  const ran = f.assertionResults.filter(a => a.status !== "pending");
  console.log(f.name.split("/").pop().padEnd(32), ran.filter(a => a.status === "passed").length + "/" + ran.length);
  for (const a of ran.filter(a => a.status === "failed"))
    console.log("  -", a.title, "\n     ", (a.failureMessages[0] || "").replace(/\u001b\[\d+m/g, "").split("\n").filter(l => l.trim()).slice(0, 4).join(" | ").slice(0, 300));
}
console.log("passed", j.numPassedTests, "of", j.numPassedTests + j.numFailedTests);' "$out"
