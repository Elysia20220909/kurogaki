#!/bin/sh
# Verify a release tag signature against .github/release-signers (OpenSSH)
# and/or .github/release-signers.asc (OpenPGP) (RFC 0010 / #250).
# Usage: scripts/release/verify-release-tag.sh <tag> [allowed-signers-file] [pgp-signers-asc-file]
set -eu

tag=${1:-}
signers=${2:-.github/release-signers}
pgp_signers=${3:-"${signers}.asc"}

if [ -z "$tag" ]; then
  echo "Usage: $0 <tag> [allowed-signers-file] [pgp-signers-asc-file]" >&2
  exit 2
fi

if ! git rev-parse -q --verify "refs/tags/$tag" >/dev/null 2>&1; then
  printf 'Tag does not exist: %s\n' "$tag" >&2
  exit 1
fi

has_ssh_signers=0
if [ -f "$signers" ] && grep -Eq '^[[:space:]]*[^#[:space:]]' "$signers"; then
  has_ssh_signers=1
fi

has_pgp_signers=0
if [ -f "$pgp_signers" ] && grep -q -- '-----BEGIN PGP PUBLIC KEY BLOCK-----' "$pgp_signers"; then
  if grep -q -- 'PRIVATE KEY' "$pgp_signers"; then
    printf 'Refusing %s: file contains a PRIVATE KEY block; only public keys may be registered.\n' "$pgp_signers" >&2
    exit 1
  fi
  has_pgp_signers=1
fi

if [ "$has_ssh_signers" -eq 0 ] && [ "$has_pgp_signers" -eq 0 ]; then
  if [ "${LIMINWALL_REQUIRE_SIGNED_TAG:-0}" = 1 ]; then
    printf 'LIMINWALL_REQUIRE_SIGNED_TAG=1 but no allowed signers are registered in %s or %s.\n' "$signers" "$pgp_signers" >&2
    exit 1
  fi
  printf 'note: no release tag signers configured in %s or %s yet; skipping cryptographic tag check (register a maintainer key to enforce signed tags).\n' "$signers" "$pgp_signers" >&2
  exit 0
fi

# 1. Try OpenSSH signed tag verification when allowed_signers has active entries.
if [ "$has_ssh_signers" -eq 1 ]; then
  if git -c gpg.format=ssh -c "gpg.ssh.allowedSignersFile=$signers" verify-tag "$tag" >/dev/null 2>&1; then
    printf 'Verified OpenSSH signature on tag %s against %s.\n' "$tag" "$signers"
    exit 0
  fi
fi

# 2. Try OpenPGP signed tag verification inside an isolated temporary GNUPGHOME
# containing ONLY the public keys registered in $pgp_signers.
tmp_gpg=""
cleanup() {
  if [ -n "${tmp_gpg:-}" ]; then
    rm -rf "$tmp_gpg"
  fi
}
trap cleanup EXIT

if [ "$has_pgp_signers" -eq 1 ]; then
  if ! command -v gpg >/dev/null 2>&1; then
    printf 'OpenPGP signers are configured in %s, but gpg is unavailable on PATH.\n' "$pgp_signers" >&2
    exit 1
  fi
  tmp_gpg=$(mktemp -d "${TMPDIR:-/tmp}/liminwall-gpg-verify.XXXXXX")
  chmod 700 "$tmp_gpg"
  GNUPGHOME="$tmp_gpg" gpg --batch --quiet --import "$pgp_signers" >/dev/null 2>&1
  if MSYS2_ENV_CONV_EXCL=GNUPGHOME GNUPGHOME="$tmp_gpg" git -c gpg.format=openpgp -c gpg.program=gpg verify-tag --raw "$tag" 2>"$tmp_gpg/raw.out" \
    && grep -q '^\[GNUPG:\] GOODSIG ' "$tmp_gpg/raw.out" \
    && grep -q '^\[GNUPG:\] VALIDSIG ' "$tmp_gpg/raw.out" \
    && ! grep -Eq '^\[GNUPG:\] (EXPSIG|EXPKEYSIG|REVKEYSIG) ' "$tmp_gpg/raw.out"; then
    printf 'Verified OpenPGP signature on tag %s against %s.\n' "$tag" "$pgp_signers"
    exit 0
  fi
fi

printf 'Failed to verify cryptographic signature on tag %s against configured signers (%s / %s).\n' "$tag" "$signers" "$pgp_signers" >&2
exit 1
