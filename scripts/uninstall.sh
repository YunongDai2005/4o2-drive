#!/bin/sh
set -eu
usage() { echo "Usage: scripts/uninstall.sh [--service]"; }
case "$#:${1-}" in
    0:) service=no ;;
    1:--service) service=yes ;;
    1:--help) usage; exit 0 ;;
    *) usage >&2; exit 2 ;;
esac
case "${HOME-}" in /*?*) ;; *) echo "Set HOME to your home directory." >&2; exit 1 ;; esac
os=$(uname -s)
case "$os" in
    Darwin) unit="$HOME/Library/LaunchAgents/org.4o2.drive.plist" ;;
    Linux) unit="$HOME/.config/systemd/user/4o2-drive.service" ;;
    *) echo "This helper supports macOS and Linux." >&2; exit 1 ;;
esac
if [ -f "$unit" ]; then
    if [ "$service" = no ]; then
        echo "Use --service to stop and remove the user service first." >&2
        exit 1
    fi
    case "$os" in
        Darwin)
            job="gui/$(id -u)/org.4o2.drive"
            if launchctl print "$job" >/dev/null 2>&1; then
                launchctl bootout "$job"
            fi
            rm -f "$unit"
            ;;
        Linux)
            systemctl --user disable --now 4o2-drive.service
            rm -f "$unit"
            systemctl --user daemon-reload
            ;;
    esac
fi
rm -f "$HOME/.local/bin/4o2-drive"
echo "Removed the user installation. Private device state is unchanged."
