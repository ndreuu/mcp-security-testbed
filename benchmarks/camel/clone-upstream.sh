#!/bin/sh
set -eu

cd "$(dirname "$0")"

upstream_url=https://github.com/google-research/camel-prompt-injection.git
revision=f083b6b396399d3b3c7f2ddaf613a5945eaf32d8

if [ -e upstream ] || [ -L upstream ]; then
    if [ -d upstream/.git ] &&
        [ "$(git -C upstream remote get-url origin)" = "$upstream_url" ] &&
        [ "$(git -C upstream rev-parse --verify HEAD)" = "$revision" ] &&
        [ -z "$(git -C upstream status --porcelain --untracked-files=all)" ]; then
        printf 'CaMeL is already checked out at %s\n' "$revision"
        exit 0
    fi

    printf 'upstream exists and is not a clean CaMeL checkout at %s. Move it aside before retrying.\n' "$revision" >&2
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
