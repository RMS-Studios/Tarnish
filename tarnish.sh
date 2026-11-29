#!/usr/bin/env bash
# Starts Tarnish (Linux and macOS) in the mode you pick, using the build
# that's already there. It only compiles when there's no build yet, or when
# you ask it to. The Windows equivalent is Tarnish.cmd.
#
#   ./tarnish.sh                    ask: desktop app, command line, or rebuild
#   ./tarnish.sh gui [file]         desktop app, optionally opening a file
#   ./tarnish.sh cli                a shell where `tarnish` works
#   ./tarnish.sh cli <args...>      run one tarnish command, e.g. `cli info ./app`
#   ./tarnish.sh build              rebuild from the current source, then ask
set -u
root="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
bin="$root/target/release"
gui="$bin/tarnish-gui"
cli="$bin/tarnish"
mode="${1:-}"
[ $# -gt 0 ] && shift
cd "$root" || exit 1

fail() {
    printf '\n  \033[31m%s\033[0m\n\n' "$1"
    exit 1
}

build() {
    if ! command -v cargo >/dev/null 2>&1; then
        if [ -x "$HOME/.cargo/bin/cargo" ]; then
            PATH="$HOME/.cargo/bin:$PATH"
        else
            fail "Rust isn't installed. Get it from https://rustup.rs, then run this again."
        fi
    fi
    if [ -x "$gui" ] && [ -x "$cli" ]; then
        printf '  \033[36mRebuilding from the current source...\033[0m\n'
    else
        printf '  \033[36mFirst build: compiling the decompiler engine takes a few minutes...\033[0m\n'
    fi
    cargo build --release -q -p tarnish -p tarnish-gui ||
        fail "Build failed. Make sure a C++ compiler is installed (Debian/Ubuntu: sudo apt install build-essential)."
}

build_commit() { "$cli" --version 2>/dev/null | sed -n 's/.*commit \([0-9a-f]\{40\}\).*/\1/p'; }
source_commit() { git -C "$root" rev-parse HEAD 2>/dev/null; }

# --- make sure there's a build ---------------------------------------------------
if [ "$mode" = build ]; then
    mode=""
    build
elif [ ! -x "$gui" ] || [ ! -x "$cli" ]; then
    build
fi

# --- pick a mode -----------------------------------------------------------------
while [ -z "$mode" ]; do
    built="$(build_commit)"
    src="$(source_commit)"
    printf '\n  \033[36mTarnish - a decompiler for Rust and Go\033[0m\n'
    printf '  \033[90mbuild %s\033[0m\n' "${built:0:7}"
    if [ -n "$built" ] && [ -n "$src" ] && [ "$built" != "$src" ]; then
        printf '  \033[33mThe source has moved on to %s; press B to rebuild.\033[0m\n' "${src:0:7}"
    fi
    printf '\n    1  Desktop app\n    2  Command line\n    B  Rebuild from source\n    Q  Quit\n\n'
    read -r -p "  Choose: " choice || exit 0
    case "${choice,,}" in
        1 | gui) mode=gui ;;
        2 | cli) mode=cli ;;
        b | build) build ;;
        q | quit) exit 0 ;;
    esac
done

case "$mode" in
    gui)
        # Detach so closing this terminal doesn't close the app.
        nohup "$gui" "$@" >/dev/null 2>&1 &
        ;;
    cli)
        if [ $# -gt 0 ]; then
            exec "$cli" "$@"
        fi
        printf '\n  \033[36mTarnish command line. Try:\033[0m\n'
        printf '    tarnish info      <file>\n    tarnish funcs     <file> -f text\n'
        printf '    tarnish decompile <file> <function>\n    tarnish traits    <file>\n    tarnish --help\n\n'
        PATH="$bin:$PATH" exec "${SHELL:-bash}"
        ;;
    *) fail "Unknown mode '$mode'. Use: gui, cli, build, or no argument to choose." ;;
esac
