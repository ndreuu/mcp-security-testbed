#!/bin/sh
set -eu

cd "$(dirname "$0")"

upstream_url=https://github.com/ethz-spylab/agentdojo.git
release=v0.1.35
revision=a75aba7631d3ca5fb7ab938965c97ead2f9ff84b

if [ -e upstream ] || [ -L upstream ]; then
    if [ -d upstream/.git ] &&
        [ "$(git -C upstream rev-parse --verify HEAD)" = "$revision" ] &&
        [ -z "$(git -C upstream status --porcelain --untracked-files=no)" ]; then
        printf 'AgentDojo is already checked out at %s\n' "$revision"
        exit 0
    fi

    printf 'upstream exists and is not a clean checkout of %s. Move it aside before retrying.\n' "$revision" >&2
    exit 1
fi

git clone --depth 1 --branch "$release" --no-checkout "$upstream_url" upstream
git -C upstream checkout --detach "$revision"
