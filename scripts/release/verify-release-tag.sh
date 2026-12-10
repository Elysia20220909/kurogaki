#!/bin/sh
# Verify a release tag signature against .github/release-signers (RFC 0010 / #250).
# Usage: scripts/release/verify-release-tag.sh <tag> [allowed-signers-file]
set -eu

tag=${1:-}
signers=${2:-.github/release-signers}

if [ -z "$tag" ]; then
  echo "Usage: $0 <tag> [allowed-signers-file]" >&2
  exit 2
fi

if ! git rev-parse -q --verify "refs/tags/$tag" >/dev/null 2>&1; then
  printf 'Tag does not exist: %s\n' "$tag" >&2
  exit 1
fi

has_signers=0
if [ -f "$signers" ] && grep -Eq '^[[:space:]]*[^#[:space:]]' "$signers"; then
  has_signers=1
fi

if [ "$has_signers" -eq 0 ]; then
  if [ "${KUROGAKI_REQUIRE_SIGNED_TAG:-0}" = 1 ]; then
    printf 'KUROGAKI_REQUIRE_SIGNED_TAG=1 but no allowed signers are registered in %s.\n' "$signers" >&2
    exit 1
  fi
  printf 'note: no release tag signers configured in %s yet; skipping cryptographic tag check (register a maintainer key to enforce signed tags).\n' "$signers" >&2
  exit 0
fi

# Enforce SSH signed tag verification via git verify-tag.
git -c gpg.format=ssh -c "gpg.ssh.allowedSignersFile=$signers" verify-tag "$tag"
