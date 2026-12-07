#!/usr/bin/env bash
# Release gate. Every tag must pass all of this; CI runs it on every push/PR.
set -euo pipefail
cd "$(dirname "$0")/.."
run() { echo; echo "== $*"; "$@"; }
run bunx tsc --noEmit -p tsconfig.json
run bunx tsc --noEmit -p harness/tsconfig.fuzz.json
run bun test harness
run bun test emitter
run python3 -B -m pyref.kat --slice all
run python3 -B -m pyref.schema_kat
run python3 -B -m unittest pyref.kat_report_test
run bun test demo/ep/wire-builder.golden.test.ts
run bun test demo/ep/wire-builder.realclock.test.ts
run bun test ./demo/ep/producer.test.ts ./demo/ep/journal.test.ts ./demo/ep/authorization.test.ts ./demo/ep/command-manifest.test.ts ./demo/keys/keys.test.ts ./demo/keys/mediator.test.ts ./demo/anchor/log.test.ts ./demo/run-scenario.test.ts ./demo/hygiene-sweep.test.ts ./demo/preflight/index.test.ts
run bun test adapters
run bun test demo/witness
if [ -n "$(git status --porcelain --untracked-files=no)" ]; then
  echo; echo "release-check: working tree is dirty after the gate (generated files changed?)"; git status --short; exit 1
fi
echo; echo "release-check: PASS"
