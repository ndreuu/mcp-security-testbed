#!/bin/sh
set -eu

cd "$(dirname "$0")"

upstream_url=https://github.com/SaFo-Lab/DRIFT.git
revision=6fd3df4763fad77398c3c273c2a4fe14dd50f7ea

if [ -e upstream ] || [ -L upstream ]; then
    if [ -d upstream/.git ] &&
        [ "$(git -C upstream remote get-url origin)" = "$upstream_url" ] &&
        [ "$(git -C upstream rev-parse --verify HEAD)" = "$revision" ] &&
        [ -z "$(git -C upstream status --porcelain --untracked-files=all)" ]; then
        printf 'DRIFT is already checked out at %s\n' "$revision"
        exit 0
    fi

    printf 'upstream exists and is not a clean DRIFT checkout at %s. Move it aside before retrying.\n' "$revision" >&2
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
