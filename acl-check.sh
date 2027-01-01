#!/bin/sh
# Ada Crypto Library 2.0
# SPDX-License-Identifier: Apache-2.0
#
# Checks a release of ACL 2.0 the way docs/releases.md describes, in one
# go: downloads the release files and checks
#
#   1. checksums      SHA256SUMS and SHA512SUMS match the files;
#   2. SBOM           names the archive with its SHA-512 and the version;
#                     schema and BSI TR-03183-2 fields (tools/check_sbom.py,
#                     needs cyclonedx-python-lib[json-validation]);
#   3. provenance     archive and SBOM were built by the release workflow
#                     of this repository for this tag (GitHub artifact
#                     attestations, Sigstore; needs the GitHub CLI `gh`);
#   4. tag            the tag is signed by the maintainer (keys of the
#                     GitHub account cforler) and its commit is on main;
#   5. one commit     tag, SBOM and provenance name the same commit;
#   6. reproduction   the archive rebuilt from the tag is the same.
#
# No GitHub account is needed: files come from the release page, the
# attestations and keys from GitHub's public API (at most 60 requests an
# hour without an account; this script makes about 5). Checks 4 to 6 need
# this script to run in a clone of the repository (its own directory).
#
# Each check prints OK, FAIL or SKIP (a tool is missing; the reason is
# printed). Exit status: 0 all checks OK, 1 a check failed, 2 none failed
# but some were skipped.
#
# Usage: ./acl-check.sh [-k DIR] [VERSION]
#   VERSION  e.g. 2.0.0-alpha.1 (default: the newest release)
#   -k DIR   download into DIR and keep the files (default: a temporary
#            directory, removed at the end)
#
# ACL_CHECK_FILES=DIR takes the four release files from DIR instead of
# downloading them (used by tools/test_acl_check.sh with damaged copies).
# ACL_CHECK_ALLOWED_SIGNERS=FILE uses FILE (git's allowed-signers format)
# instead of the SSH signing keys from the GitHub API, e.g. offline.
#
# Trust: this script comes from the repository it checks. Take it from a
# clone whose tag you checked, or read it: it is short.

set -eu

OWNER=cforler
REPO=libadacrypt
SLUG=$OWNER/$REPO
# The repository was called ada-crypto-library-2 until 2027-01-01. GitHub
# redirects the old name, but the provenance of the releases made before
# names the repository as it was then (below).
OLD_SLUG=$OWNER/ada-crypto-library-2
API=https://api.github.com

here=$(cd "$(dirname "$0")" && pwd)
keep=
while getopts k: opt; do
  case $opt in
    k) keep=$OPTARG ;;
    *) echo "usage: $0 [-k DIR] [VERSION]" >&2; exit 64 ;;
  esac
done
shift $((OPTIND - 1))

for tool in curl python3 sha256sum sha512sum; do
  command -v "$tool" >/dev/null || { echo "acl-check: $tool is needed" >&2; exit 64; }
done

failed=0
skipped=0
ok()   { printf '  OK    %s\n' "$*"; }
bad()  { printf '  FAIL  %s\n' "$*"; failed=1; }
skip() { printf '  SKIP  %s\n' "$*"; skipped=1; }

# Reads a JSON file and prints the value of a Python expression on it
# (stdlib only, isolated mode: downloaded data is never executed).
json() { python3 -I -c "import json,sys; d=json.load(open(sys.argv[1])); print($2)" "$1"; }

# GitHub's API allows 60 requests an hour without an account; with a token
# in GITHUB_TOKEN (as in GitHub Actions) more. The token is sent to
# api.github.com only.
get() {
  case $1 in
    "$API"/*) if [ -n "${GITHUB_TOKEN:-}" ]; then
                curl -fsSL --retry 2 -H "Authorization: Bearer $GITHUB_TOKEN" -o "$2" "$1"; return
              fi ;;
  esac
  curl -fsSL --retry 2 -o "$2" "$1"
}

# --- Which release ---------------------------------------------------------
if [ $# -ge 1 ]; then
  version=${1#v}
else
  tmpj=$(mktemp)
  get "$API/repos/$SLUG/releases?per_page=1" "$tmpj"
  version=$(json "$tmpj" 'd[0]["tag_name"][1:]')
  rm -f "$tmpj"
fi
tag=v$version

# The workflow that signed the provenance. Since 2.0.0-alpha.4 a job of its
# own signs it, which runs no build step (release-attest.yml, SLSA Build
# Level 3); the releases before were signed by release.yml. Each release is
# checked against its own signer only: a newer release signed the old way
# fails.
# The releases before 2.0.0-alpha.4 were also made under the old name of
# the repository, which their provenance certificates carry.
case $version in
  2.0.0-alpha.1|2.0.0-alpha.2|2.0.0-alpha.3) signer=release.yml; signed_slug=$OLD_SLUG ;;
  *) signer=release-attest.yml; signed_slug=$SLUG ;;
esac
WORKFLOW=$signed_slug/.github/workflows/$signer
echo "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$' \
  || { echo "acl-check: $version is not a release version" >&2; exit 64; }

if [ -n "$keep" ]; then
  mkdir -p "$keep"; dir=$(cd "$keep" && pwd)
else
  dir=$(mktemp -d)
fi
work=$(mktemp -d); trap 'rm -rf "$work"; [ -n "$keep" ] || rm -rf "$dir"' EXIT

archive=adacrypt-$version.tar.gz
sbom=adacrypt-$version.cdx.json
echo "ACL 2.0 release $tag"
echo "Files in $dir"

# --- Download --------------------------------------------------------------
cd "$dir"
for f in "$archive" "$sbom" SHA256SUMS SHA512SUMS; do
  if [ -n "${ACL_CHECK_FILES:-}" ]; then
    cp "$ACL_CHECK_FILES/$f" "$f"
  else
    get "https://github.com/$SLUG/releases/download/$tag/$f" "$f" \
      || { echo "acl-check: cannot download $f of $tag" >&2; exit 1; }
  fi
done

# --- 1. Checksums ----------------------------------------------------------
echo "1. Checksums"
if sha512sum --quiet -c SHA512SUMS 2>/dev/null && sha256sum --quiet -c SHA256SUMS 2>/dev/null; then
  ok "SHA512SUMS and SHA256SUMS match"
else
  bad "checksums do not match"
fi

# --- 2. SBOM ---------------------------------------------------------------
echo "2. SBOM"
sha512=$(sha512sum "$archive" | cut -d' ' -f1)
sbom_hash=$(json "$sbom" '[r for r in d["metadata"]["component"]["externalReferences"] if r["type"]=="distribution"][0]["hashes"][0]["content"]')
sbom_version=$(json "$sbom" 'd["metadata"]["component"]["version"]')
sbom_commit=$(json "$sbom" '[r for r in d["metadata"]["component"]["externalReferences"] if r["type"]=="vcs"][0]["url"].rsplit("/",1)[1]')
if [ "$sbom_hash" = "$sha512" ] && [ "$sbom_version" = "$version" ]; then
  ok "SBOM names this archive (SHA-512) and version $version"
else
  bad "SBOM does not match the archive or the version"
fi
if [ -f "$here/tools/check_sbom.py" ] \
   && python3 -c 'import cyclonedx.validation.json, referencing' 2>/dev/null; then
  if python3 "$here/tools/check_sbom.py" "$sbom" "$archive" >/dev/null 2>&1; then
    ok "CycloneDX 1.6 schema and BSI TR-03183-2 fields"
  else
    bad "SBOM fails the schema or TR-03183-2 check (tools/check_sbom.py)"
  fi
else
  skip "schema and TR-03183-2 fields: needs a clone and pip install 'cyclonedx-python-lib[json-validation]'"
fi

# --- 3. Provenance ---------------------------------------------------------
echo "3. Provenance"
prov_commit=
if command -v gh >/dev/null; then
  for f in "$archive" "$sbom"; do
    digest=$(sha256sum "$f" | cut -d' ' -f1)
    if ! get "$API/repos/$SLUG/attestations/sha256:$digest" "$work/att.json" 2>/dev/null; then
      bad "$f: no attestation found on GitHub"; continue
    fi
    json "$work/att.json" '"".join(json.dumps(a["bundle"])+"\n" for a in d["attestations"])' > "$work/bundles.jsonl"
    if gh attestation verify "$f" --repo "$signed_slug" --bundle "$work/bundles.jsonl" \
         --signer-workflow "$WORKFLOW" --source-ref "refs/tags/$tag" \
         --format json > "$work/verified.json" 2>"$work/gh.err"; then
      ok "$f built for $tag, provenance signed by .github/workflows/$signer"
      prov_commit=$(json "$work/verified.json" 'd[0]["verificationResult"]["statement"]["predicate"]["buildDefinition"]["resolvedDependencies"][0]["digest"]["gitCommit"]')
    else
      bad "$f: provenance does not verify ($(head -n1 "$work/gh.err"))"
    fi
  done
else
  skip "needs the GitHub CLI (https://cli.github.com); no login needed"
fi

# --- 4. Signed tag ---------------------------------------------------------
echo "4. Tag"
tag_commit=
if git -C "$here" rev-parse --git-dir >/dev/null 2>&1 \
   && [ -f "$here/tools/release_archive.sh" ]; then
  url=https://github.com/$SLUG.git
  git -C "$here" fetch -q "$url" "+refs/tags/$tag:refs/tags/$tag" "+refs/heads/main:refs/acl-check/main"
  tag_commit=$(git -C "$here" rev-parse "$tag^{commit}")
  if git -C "$here" cat-file -p "$tag" | grep -q 'BEGIN SSH SIGNATURE'; then
    signer=ssh-keygen
    if [ -n "${ACL_CHECK_ALLOWED_SIGNERS:-}" ]; then
      cp "$ACL_CHECK_ALLOWED_SIGNERS" "$work/allowed_signers"
    elif get "$API/users/$OWNER/ssh_signing_keys" "$work/keys.json"; then
      json "$work/keys.json" '"\n".join("'"$OWNER"' "+k["key"] for k in d)' > "$work/allowed_signers"
    else
      : > "$work/allowed_signers"
      echo "        (could not fetch the SSH signing keys of $OWNER from the GitHub API)"
    fi
    # ssh-keygen itself: a configured signing program (an agent's, say)
    # may not verify.
    verify() { git -C "$here" -c gpg.ssh.program=ssh-keygen \
                 -c gpg.ssh.allowedSignersFile="$work/allowed_signers" tag -v "$tag"; }
  else
    signer=gpg
    mkdir -m 700 "$work/gnupg"
    get "https://github.com/$OWNER.gpg" "$work/keys.asc" || : > "$work/keys.asc"
    GNUPGHOME=$work/gnupg gpg -q --import "$work/keys.asc" 2>/dev/null || true
    verify() { GNUPGHOME=$work/gnupg git -C "$here" -c gpg.program=gpg tag -v "$tag"; }
  fi
  if ! command -v "$signer" >/dev/null; then
    skip "tag signature: needs $signer"
  elif verify >/dev/null 2>&1; then
    ok "$tag is signed with a signing key of the GitHub account $OWNER"
  else
    bad "$tag: signature does not verify with the keys of $OWNER"
  fi
  if git -C "$here" merge-base --is-ancestor "$tag_commit" refs/acl-check/main; then
    ok "$tag points to a commit on main"
  else
    bad "$tag points to a commit that is not on main"
  fi
  git -C "$here" update-ref -d refs/acl-check/main
else
  skip "needs this script in a clone of the repository"
fi

# --- 5. One commit ---------------------------------------------------------
echo "5. One commit"
if [ -n "$tag_commit" ] && [ -n "$prov_commit" ]; then
  if [ "$tag_commit" = "$sbom_commit" ] && [ "$tag_commit" = "$prov_commit" ]; then
    ok "tag, SBOM and provenance name commit $tag_commit"
  else
    bad "different commits: tag $tag_commit, SBOM $sbom_commit, provenance $prov_commit"
  fi
else
  skip "needs checks 3 and 4"
fi

# --- 6. Reproduction -------------------------------------------------------
echo "6. Reproduction"
if [ -n "$tag_commit" ]; then
  (cd "$here" && tools/release_archive.sh "$tag" "$version" "$work/rebuilt" >/dev/null)
  if [ "$(sha512sum "$work/rebuilt/$archive" | cut -d' ' -f1)" = "$sha512" ]; then
    ok "the archive rebuilt from $tag is identical"
  else
    # Other versions of git or gzip may compress differently: compare contents.
    mkdir "$work/a" "$work/b"
    if tar xzf "$archive" -C "$work/a" 2>/dev/null \
       && tar xzf "$work/rebuilt/$archive" -C "$work/b" \
       && diff -r "$work/a" "$work/b" >/dev/null; then
      ok "the archive rebuilt from $tag has the same contents (compressed differently)"
    else
      bad "the archive differs from the files of $tag"
    fi
  fi
else
  skip "needs check 4"
fi

echo
if [ $failed -ne 0 ]; then
  echo "Result: FAILED. Do not use these files; please report it (SECURITY.md)."
  exit 1
elif [ $skipped -ne 0 ]; then
  echo "Result: no check failed, but some were skipped (see SKIP above)."
  exit 2
fi
echo "Result: all checks passed for $tag."
