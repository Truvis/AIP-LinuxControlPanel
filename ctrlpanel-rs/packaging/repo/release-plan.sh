#!/bin/sh
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
# Decide what the release workflow publishes, and print it as tag=, release= and ref= lines for
# $GITHUB_OUTPUT:
#   a tag pushed                 release that tag (ref: the tag)
#   a commit on main             release vVERSION (Cargo.toml) if it has no release and no tag yet,
#                                to be tagged on this commit; otherwise no release (the package
#                                repositories are still rebuilt)
#   run by hand with a tag       release that tag (ref: the tag, or this commit if it is new)
#   run by hand with no tag      no release
#
# Environment, from the workflow: EVENT, REF_TYPE, REF_NAME, INPUT_TAG, GITHUB_SHA, GH_REPO, and
# GH_TOKEN for gh.

set -eu
here=$(cd "$(dirname "$0")" && pwd)
version=$(awk -F'"' '/^version = / { print $2; exit }' "$here/../../Cargo.toml")
[ -n "$version" ] || { echo "release-plan: no version in Cargo.toml" >&2; exit 1; }

# gh api answers 404 (non-zero) for a tag or release that doesn't exist
has_tag() { gh api "repos/$GH_REPO/git/ref/tags/$1" >/dev/null 2>&1; }
has_release() { gh api "repos/$GH_REPO/releases/tags/$1" >/dev/null 2>&1; }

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
echo "release-plan: $EVENT on ${REF_NAME-}: version $version, tag ${tag:-none}, release $release, ref $ref" >&2
printf 'tag=%s\nrelease=%s\nref=%s\n' "$tag" "$release" "$ref"
