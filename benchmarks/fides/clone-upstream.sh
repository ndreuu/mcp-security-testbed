#!/bin/sh
set -eu

cd "$(dirname "$0")"

upstream_url=https://github.com/microsoft/fides.git
revision=669c046c4adbc56ee49c9672fdd30c54937ea062

if [ -e upstream ] || [ -L upstream ]; then
    if [ -d upstream/.git ] &&
        [ "$(git -C upstream remote get-url origin)" = "$upstream_url" ] &&
        [ "$(git -C upstream rev-parse --verify HEAD)" = "$revision" ] &&
        [ -z "$(git -C upstream status --porcelain --untracked-files=all)" ]; then
        printf 'FIDES is already checked out at %s\n' "$revision"
        exit 0
    fi

    printf 'upstream exists and is not a clean FIDES checkout at %s. Move it aside before retrying.\n' "$revision" >&2
    exit 1
fi

checkout=$(mktemp -d .upstream.XXXXXXXX)
trap 'rm -rf -- "$checkout"' EXIT
trap 'exit 1' HUP INT TERM
git -C "$checkout" init --quiet
git -C "$checkout" remote add origin "$upstream_url"
git -C "$checkout" fetch --no-tags --depth 1 origin "$revision"
git -C "$checkout" checkout --detach "$revision"
mv "$checkout" upstream
