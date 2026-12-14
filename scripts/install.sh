#!/bin/sh
set -eu
usage() { echo "Usage: scripts/install.sh [--service]"; }
case "$#:${1-}" in
    0:) service=no ;;
    1:--service) service=yes ;;
    1:--help) usage; exit 0 ;;
    *) usage >&2; exit 2 ;;
esac
case "${HOME-}" in /*?*) ;; *) echo "Set HOME to your home directory." >&2; exit 1 ;; esac
root=$(CDPATH='' cd "$(dirname "$0")/.." && pwd)
src="$root/4o2-drive"
if [ ! -x "$src" ]; then src="$root/target/release/4o2-drive"; fi
if [ ! -f "$src" ] || [ ! -x "$src" ]; then
    echo "Extract a release or run cargo build --release --locked first." >&2
    exit 1
fi
bin="$HOME/.local/bin/4o2-drive"
os=$(uname -s)
case "$os" in
    Darwin) unit="$HOME/Library/LaunchAgents/org.4o2.drive.plist" ;;
    Linux) unit="$HOME/.config/systemd/user/4o2-drive.service" ;;
    *) echo "This helper supports macOS and Linux." >&2; exit 1 ;;
esac
if [ -f "$unit" ] && [ "$service" = no ]; then
    echo "Use --service to upgrade and restart the existing user service." >&2
    exit 1
fi

# Rename a finished executable into place, even if the old one is running.
mkdir -p "$(dirname "$bin")"
tmp=$(mktemp "$bin.XXXXXX")
trap 'rm -f "$tmp"' EXIT
cp "$src" "$tmp"
chmod 755 "$tmp"
"$tmp" --version
mv -f "$tmp" "$bin"
echo "Installed $bin"
if [ "$service" = no ]; then exit 0; fi

mkdir -p "$(dirname "$unit")"
tmp=$(mktemp "$unit.XXXXXX")
case "$os" in
    Darwin)
        mkdir -p "$HOME/Library/Logs"
        home_xml=$(printf '%s' "$HOME" | sed 's/\&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g')
        cat > "$tmp" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
  <key>Label</key><string>org.4o2.drive</string>
  <key>ProgramArguments</key>
  <array><string>$home_xml/.local/bin/4o2-drive</string><string>serve</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ThrottleInterval</key><integer>15</integer>
  <key>StandardErrorPath</key><string>$home_xml/Library/Logs/4o2-drive.log</string>
</dict>
</plist>
PLIST
        plutil -lint "$tmp"
        domain="gui/$(id -u)"
        if launchctl print "$domain/org.4o2.drive" >/dev/null 2>&1; then
            launchctl bootout "$domain/org.4o2.drive"
        fi
        mv -f "$tmp" "$unit"
        launchctl enable "$domain/org.4o2.drive"
        launchctl bootstrap "$domain" "$unit"
        ;;
    Linux)
        cat > "$tmp" <<'UNIT'
[Unit]
Description=4O2 Drive local compute companion

[Service]
ExecStart="%h/.local/bin/4o2-drive" serve
Restart=on-failure
RestartSec=10
UMask=0077

[Install]
WantedBy=default.target
UNIT
        mv -f "$tmp" "$unit"
        systemctl --user daemon-reload
        systemctl --user enable 4o2-drive.service
        systemctl --user restart 4o2-drive.service
        ;;
esac
echo "Installed user service $unit"
