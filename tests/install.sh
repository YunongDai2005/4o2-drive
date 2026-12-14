#!/usr/bin/env bash
# Exercise an extracted release without changing the real user's services.
set -euo pipefail
archive=${1:?expected a release .tar.gz}
name=$(basename "$archive" .tar.gz)
(
    cd "$(dirname "$archive")"
    if command -v sha256sum >/dev/null; then
        sha256sum -c "$name.tar.gz.sha256"
    else
        shasum -a 256 -c "$name.tar.gz.sha256"
    fi
)
mkdir -p target
work=$(mktemp -d "$PWD/target/install.XXXXXX")
trap 'rm -rf "$work"' EXIT
tar -xzf "$archive" -C "$work"
cd "$work/$name"
host=$(uname -s)
export HOME="$work/Home & Test"
export PATH="$work/bin:$PATH"
mkdir -p "$HOME" "$work/bin"
cat > "$work/bin/manager" <<'MOCK'
#!/bin/sh
set -eu
case "$(basename "$0")" in
    uname) echo "$PLATFORM" ;;
    systemctl) test "$1" = --user; echo "$*" >> "$HOME/actions" ;;
    launchctl)
        case "$2" in gui/*) ;; *) exit 1 ;; esac
        echo "$*" >> "$HOME/actions"
        case "$1" in
            print) test -f "$HOME/loaded" ;;
            bootstrap) test -f "$3"; touch "$HOME/loaded" ;;
            bootout) rm "$HOME/loaded" ;;
        esac ;;
esac
MOCK
chmod +x "$work/bin/manager"
for cmd in uname systemctl launchctl; do ln -s manager "$work/bin/$cmd"; done

bin="$HOME/.local/bin/4o2-drive"
export PLATFORM=Linux
scripts/install.sh
cmp "$bin" 4o2-drive
"$bin" --version
scripts/uninstall.sh
test ! -e "$bin" && test ! -e "$HOME/actions" || exit 1

mkdir -p "$HOME/.config/4o2-drive"
echo keep > "$HOME/.config/4o2-drive/state.json"
for PLATFORM in Linux Darwin; do
    if [[ $PLATFORM == Darwin ]]; then
        # Only exercise launchd on macOS with the real property list validator.
        [[ $host == Darwin ]] || continue
        unit="$HOME/Library/LaunchAgents/org.4o2.drive.plist"
    else
        unit="$HOME/.config/systemd/user/4o2-drive.service"
    fi
    : > "$HOME/actions"
    scripts/install.sh --service
    scripts/install.sh --service
    test -f "$unit"
    if scripts/uninstall.sh 2>/dev/null; then exit 1; fi
    cmp "$bin" 4o2-drive
    if [[ $PLATFORM == Darwin ]]; then
        grep -F 'Home &amp; Test/.local/bin/4o2-drive' "$unit"
        grep '^bootstrap gui/' "$HOME/actions"
    else
        grep -F 'ExecStart="%h/.local/bin/4o2-drive" serve' "$unit"
        grep '^--user restart ' "$HOME/actions"
    fi
    scripts/uninstall.sh --service
    if [[ $PLATFORM == Darwin ]]; then
        test ! -e "$HOME/loaded"
    else
        grep '^--user disable --now ' "$HOME/actions"
    fi
    test ! -e "$unit"
    test ! -e "$bin"
    grep -q '^keep$' "$HOME/.config/4o2-drive/state.json"
done
