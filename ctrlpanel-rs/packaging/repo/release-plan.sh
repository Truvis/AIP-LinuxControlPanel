#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Decide what the release workflow publishes, and print it as tag=, release=, ref= and pages=
# lines for $GITHUB_OUTPUT:
#   a tag pushed                 release that tag (ref: the tag)
#   a commit on main             release vVERSION (Cargo.toml) if it has no release and no tag yet,
#                                to be tagged on this commit; otherwise no release, and the package
#                                repositories rebuilt only if the commits changed packaging/repo or
#                                the workflow
#   run by hand with a tag       release that tag (ref: the tag, or this commit if it is new)
#   run by hand with no tag      no release; the repositories rebuilt
# After a release the repositories are always rebuilt.
#
# Environment, from the workflow: EVENT, REF_TYPE, REF_NAME, INPUT_TAG, GITHUB_SHA, BEFORE (the
# commit main was at before the push), GH_REPO, and GH_TOKEN for gh.

set -eu
here=$(cd "$(dirname "$0")" && pwd)
version=$(awk -F'"' '/^version = / { print $2; exit }' "$here/../../Cargo.toml")
[ -n "$version" ] || { echo "release-plan: no version in Cargo.toml" >&2; exit 1; }

# exists PATH: whether the API has it. gh api fails with "(HTTP 404)" for a tag or a release that
# doesn't exist; any other failure (a 502, a rate limit, no network) says nothing about it, and
# taking it for "not there" would release over a version that is already out: stop instead.
exists() {
    if err=$(gh api "$1" 2>&1 >/dev/null); then return 0; fi
    case $err in *"(HTTP 404)"*) return 1 ;; esac
    echo "release-plan: couldn't ask GitHub for $1: $err" >&2
    exit 1
}
has_tag() { exists "repos/$GH_REPO/git/ref/tags/$1"; }
has_release() { exists "repos/$GH_REPO/releases/tags/$1"; }

case $EVENT in
    push)
        if [ "$REF_TYPE" = tag ]; then
            tag=$REF_NAME release=true
        else
            tag=v$version
            if has_release "$tag" || has_tag "$tag"; then release=false; else release=true; fi
        fi
        ;;
    workflow_dispatch)
        tag=${INPUT_TAG-}
        if [ -n "$tag" ]; then release=true; else release=false; fi
        ;;
    *)
        echo "release-plan: unexpected event $EVENT" >&2
        exit 1
        ;;
esac
if [ "$release" = true ] && has_tag "$tag"; then ref=refs/tags/$tag; else ref=$GITHUB_SHA; fi

# the package repositories: after a release, by hand, or when the push changed what builds them
pages=false
if [ "$release" = true ] || [ "$EVENT" = workflow_dispatch ]; then
    pages=true
elif [ -n "${BEFORE-}" ] && [ "${BEFORE#*[!0]}" != "$BEFORE" ]; then
    # BEFORE is all zeros for a branch that didn't exist before: nothing to compare with
    if changed=$(gh api "repos/$GH_REPO/compare/$BEFORE...$GITHUB_SHA" --jq '.files[].filename' 2>/dev/null); then
        if echo "$changed" | grep -Eq '^(ctrlpanel-rs/packaging/repo/|\.github/workflows/release\.yml$)'; then pages=true; fi
    else
        echo "release-plan: couldn't compare $BEFORE with $GITHUB_SHA: the repositories stay as they are" >&2
    fi
fi
echo "release-plan: $EVENT on ${REF_NAME-}: version $version, tag ${tag:-none}, release $release, ref $ref, pages $pages" >&2
printf 'tag=%s\nrelease=%s\nref=%s\npages=%s\n' "$tag" "$release" "$ref" "$pages"
