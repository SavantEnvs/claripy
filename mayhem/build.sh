#!/usr/bin/env bash
#
# mayhem/build.sh — claripy is pure Python: the "build" is one ELF launcher per Atheris harness
# (Mayhem needs an ELF cmd:) plus one for the functional suite. All Python dependencies (z3-solver,
# cachetools, atheris, pytest) are installed into the image by mayhem/Dockerfile, so this script
# needs no network and is idempotent.
set -euo pipefail

[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

SRC="${SRC:-/mayhem}"
cd "$SRC"

: "${CC:=clang}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"

echo "SANITIZER_FLAGS=${SANITIZER_FLAGS:-<unset>} (pure-Python project; not applied to the exec shims)"

build_launcher() {
  local out="$1" script="$2"
  echo "--- launcher $SRC/$out -> $script ---"
  "$CC" $DEBUG_FLAGS -O1 -DPY_SCRIPT="\"$script\"" -o "$SRC/$out" mayhem/launcher.c
  chmod +x "$SRC/$out"
}

for t in bvv solver simplify pickle fp z3 vsa; do
  build_launcher "fuzz-$t" "$SRC/mayhem/fuzz_$t.py"
done
build_launcher claripy-tests "$SRC/mayhem/run_tests.py"

# Fail the build early if the Python side is not usable.
python3 -c "import sys; sys.path.insert(0, '$SRC'); import claripy, atheris, pytest; print('claripy', claripy.__version__)"
echo "build.sh complete"
