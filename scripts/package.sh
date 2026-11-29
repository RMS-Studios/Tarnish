#!/usr/bin/env bash
# Builds a Linux release package of Tarnish, named after the commit it was
# built from. The Windows equivalent is scripts/package.ps1.
#
#   scripts/package.sh [--out target/dist] [--no-build]
#
# Produces, in the output directory:
#   Tarnish-<short>-linux-x64/          the app, ready to run
#   Tarnish-<short>-linux-x64.tar.gz    the same, archived (keeps the executable bits)
#   build.json                          what this build is; the update check reads it
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"
out="target/dist"
build=1
while [ $# -gt 0 ]; do
    case "$1" in
        --out) out="$2"; shift 2 ;;
        --no-build) build=0; shift ;;
        *) echo "unknown option $1" >&2; exit 2 ;;
    esac
done
export TARNISH_NO_UPDATE_CHECK=1

# --- which commit -------------------------------------------------------------------
commit="${GITHUB_SHA:-$(git rev-parse HEAD)}"
short="${commit:0:7}"
commit_time="$(git log -1 --format=%ct "$commit")"
date="$(date -u -d "@$commit_time" +%Y-%m-%d)"
repo="${GITHUB_REPOSITORY:-RMS-Studios/Tarnish}"
name="Tarnish-$short-linux-x64"
tag="build-$short"
title="Tarnish $short ($date)"

# --- build --------------------------------------------------------------------------
if [ "$build" = 1 ]; then
    TARNISH_COMMIT="$commit" TARNISH_COMMIT_TIME="$commit_time" cargo build --release -p tarnish -p tarnish-gui
fi
stamp="$(target/release/tarnish --version)"
case "$stamp" in
    *"$commit"*) ;;
    *) echo "the built tarnish says '$stamp', not commit $commit; rebuild without --no-build" >&2; exit 1 ;;
esac

# --- assemble -----------------------------------------------------------------------
dir="$out/$name"
rm -rf "$dir"
mkdir -p "$dir/engine"
cp target/release/tarnish target/release/tarnish-gui "$dir/"
cp -r engine/specs "$dir/engine/specs"
cp engine/LICENSE engine/NOTICE "$dir/engine/"
cp LICENSE NOTICE README.md "$dir/"
cp packaging/tarnish.sh "$dir/tarnish.sh"
cp assets/icon/tarnish-256.png "$dir/tarnish.png"
chmod +x "$dir/tarnish" "$dir/tarnish-gui" "$dir/tarnish.sh"
# Linux keeps debug info inside the executable (Windows puts it in a PDB),
# which makes the app a few hundred MB; ship it without.
strip --strip-debug "$dir/tarnish" "$dir/tarnish-gui"

# Compile the processor specs now, so the first decompile doesn't wait for it.
TARNISH_HOME="$dir" "$dir/tarnish" prepare-specs >/dev/null

# --- describe -----------------------------------------------------------------------
json=$(cat <<EOF
{
  "commit": "$commit",
  "short": "$short",
  "commit_time": $commit_time,
  "date": "$date",
  "title": "$title",
  "tag": "$tag",
  "url": "https://github.com/$repo/releases/tag/$tag",
  "asset": "$name.tar.gz"
}
EOF
)
printf '%s\n' "$json" > "$dir/build.json"
printf '%s\n' "$json" > "$out/build.json"

tar -C "$out" -czf "$out/$name.tar.gz" "$name"
echo "packaged $title"
echo "  $out/$name.tar.gz"

if [ -n "${GITHUB_OUTPUT:-}" ]; then
    { echo "tag=$tag"; echo "title=$title"; echo "archive=$out/$name.tar.gz"; echo "short=$short"; } >> "$GITHUB_OUTPUT"
fi
