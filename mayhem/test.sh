#!/usr/bin/env bash
#
# mayhem/test.sh — RUN this repo's OWN functional test suite (already built by mayhem/build.sh).
# exit 0 = pass. EDIT per repo. PATCH-grade oracle: after an agent patches the source, the grader
# rebuilds (build.sh) then runs this. DELETE this file if the repo has no meaningful tests.
#
# IMPORTANT:
#  * Must assert BEHAVIOR/OUTPUT, not just exit status. The oracle has to check asserted values /
#    golden-output diffs / known-answer results — so a PATCH that "fixes" a bug by making the program
#    exit(0) (or any no-op) FAILS here. Running inputs and checking only "exit 0 / didn't crash" is
#    NOT a functional test (it's trivially reward-hackable) — use the project's real assertion suite.
#  * Do NOT build here — mayhem/build.sh already compiled the test suite (with the project's normal
#    flags). This script only RUNS the pre-built tests and reports counts. If the test runner is
#    missing, that's a build.sh bug — fail loudly rather than silently rebuilding.
#  * REQUIRED OUTPUT — a CTRF (https://ctrf.io) summary so Mayhem/the PATCH grader reads the counts:
#      - writes a CTRF JSON report to ${CTRF_REPORT:-$SRC/ctrf-report.json}, and
#      - prints a one-line `CTRF {...}` marker to stdout (same JSON, compact).
#    Only `results.summary` (with tests/passed/failed/pending/skipped/other) is required.
#    Use the emit_ctrf helper below; it computes tests = passed+failed+skipped and sets the exit
#    code (0 iff failed==0). Map your framework's output to passed/failed/skipped.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"   # build parallelism; env-overridable, falls back to nproc (use -j"$MAYHEM_JOBS")
cd "$SRC"

# emit_ctrf <tool> <passed> <failed> [skipped] [pending] [other]
# Writes a CTRF report (file + stdout `CTRF {...}` marker) and returns non-zero iff failed>0.
emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

# Upstream's own suite: scripts/test.py drives runners/test_runner (built by build.sh) over every
# tests/*.toml suite, as upstream's Makefile does (TESTS ?= $(wildcard tests/*.toml)). Every case
# asserts file contents / dir listings / error codes with LFS_ASSERT, so a neutered library fails.
# Power-loss permutations (-Pnone) are skipped to keep this to seconds; all 20 suites run, including
# badblocks/exhaustion/relocations/shrink/powerloss/compat (compat aliases lfsp to the current version
# when LFSP is unset).
RUNNER="$SRC/runners/test_runner"
if [ ! -x "$RUNNER" ]; then
  echo "test.sh: $RUNNER missing — mayhem/build.sh must build it" >&2
  emit_ctrf "littlefs-test.py" 0 1 0
  exit 1
fi
shopt -s nullglob
args=(tests/*.toml)
if [ "${#args[@]}" -eq 0 ]; then
  echo "test.sh: no tests/*.toml suites found" >&2
  emit_ctrf "littlefs-test.py" 0 1 0
  exit 1
fi
out=$(env -u SRC ./scripts/test.py "$RUNNER" -Pnone -j"$MAYHEM_JOBS" "${args[@]}" 2>&1)
rc=$?
echo "$out" | tail -n 30
line=$(echo "$out" | grep -E '^done: [0-9]+/[0-9]+ passed, [0-9]+/[0-9]+ failed' | tail -n1)
if [ -z "$line" ]; then
  echo "test.sh: no summary from scripts/test.py (rc=$rc)" >&2
  emit_ctrf "littlefs-test.py" 0 1 0
  exit 1
fi
passed=$(echo "$line" | sed -E 's/^done: ([0-9]+)\/([0-9]+) passed, ([0-9]+)\/.*/\1/')
total=$(echo "$line" | sed -E 's/^done: ([0-9]+)\/([0-9]+) passed.*/\2/')
failed=$(echo "$line" | sed -E 's/.* passed, ([0-9]+)\/.*/\1/')
# Known answer: all 20 suites with -Pnone are 10384 permutations at 6cb4e86; an empty/neutered
# runner or a dropped suite yields far fewer (the 14-suite subset alone was 9405).
if [ "$total" -lt 10000 ] || [ "$rc" -ne 0 ]; then
  failed=$(( failed > 0 ? failed : 1 ))
fi
emit_ctrf "littlefs-test.py" "$passed" "$failed" 0
