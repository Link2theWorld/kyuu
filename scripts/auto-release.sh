#!/bin/sh
set -eu

stable='^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'
for attempt in 1 2 3 4 5; do
    git fetch --tags origin
    version=$(git tag --points-at "$GITHUB_SHA" --sort=-v:refname | grep -E "$stable" | head -1)
    if [ -n "$version" ]; then
        if gh release view "$version" >/dev/null; then
            echo "Release $version already exists"
            exit 0
        fi
        break
    fi

    latest=$(git tag --sort=-v:refname | grep -E "$stable" | head -1)
    if [ -n "$latest" ] && git merge-base --is-ancestor "$GITHUB_SHA" "refs/tags/$latest"; then
        echo "Commit already included in $latest"
        exit 0
    fi
    latest=${latest:-v0.0.0}
    version="${latest%.*}.$((${latest##*.} + 1))"
    if git push origin "$GITHUB_SHA:refs/tags/$version"; then
        break
    fi
    # Another main run may have reserved this patch first.
    if [ "$attempt" = 5 ]; then exit 1; fi
done

# GITHUB_TOKEN tag pushes do not trigger workflows. Dispatch on the tag
# so Cosign still signs with the release.yml@refs/tags/v... identity.
gh workflow run release.yml --ref "$version" -f "version=$version"
