#!/bin/sh
#
# In-container half of the Liminwall Sigma live event-matching test. run.sh launches
# this inside a Python container with the Sigma rule tree (atomic rules and the
# correlation/ subtree) mounted read-only at /sigma and this directory at /src. It
# installs a pinned pySigma, then hands off to check.py, which asserts that every
# atomic rule matches its malicious sample events and stays quiet on its benign
# ones, and that every correlation rule fires on its positive timeline and stays
# quiet on its negative ones (see check.py's header for the trust model and
# scope). pySigma does the parsing; check.py walks the compiled condition tree and
# aggregation spec and tests each sample event or timeline against it.
#
# POSIX sh (the slim image ships dash). Exits non-zero if any assertion fails.
set -eu

VERSION="${PYSIGMA_VERSION:-2.0.0}"

# Run one install step with its output captured. A green run stays quiet; a failed
# step names the exact command and prints everything it wrote, so a network or
# resolver error shows up in the CI log instead of a bare "exit code 1".
install_step() {
  if install_out="$("$@" 2>&1)"; then return 0; else install_rc=$?; fi
  printf 'ERROR: install step failed (exit %s): %s\n' "$install_rc" "$*" >&2
  printf '%s\n' "$install_out" | sed 's/^/    | /' >&2
  exit "$install_rc"
}

install_step pip install --quiet --disable-pip-version-check "pysigma==${VERSION}"

exec python3 /src/check.py
