#!/usr/bin/env bash
# Tarnish (Linux release): choose the desktop app or the command line.
#   ./tarnish.sh             ask
#   ./tarnish.sh gui [file]  desktop app, optionally opening a file
#   ./tarnish.sh cli         a shell where `tarnish` works
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
mode="${1:-}"
[ $# -gt 0 ] && shift

if [ -z "$mode" ]; then
    printf '\n  Tarnish - a decompiler for Rust and Go\n\n    1  Desktop app\n    2  Command line\n    Q  Quit\n\n'
    read -r -p "  Choose: " choice || exit 0
    case "${choice,,}" in
        1) mode=gui ;;
        2) mode=cli ;;
        *) exit 0 ;;
    esac
fi

case "$mode" in
    gui) nohup "$here/tarnish-gui" "$@" >/dev/null 2>&1 & ;;
    cli)
        printf '\n  Tarnish command line. Try:\n'
        printf '    tarnish info      <file>\n    tarnish funcs     <file> -f text\n'
        printf '    tarnish decompile <file> <function>\n    tarnish traits    <file>\n    tarnish --help\n\n'
        PATH="$here:$PATH" exec "${SHELL:-bash}"
        ;;
    *) echo "Use: ./tarnish.sh [gui|cli]"; exit 1 ;;
esac
