#!/bin/sh
set -eu

# Stop and disable the service on package removal (DEB: "remove", RPM: "0").
if [ "${1:-}" = "remove" ] || [ "${1:-}" = "0" ]; then
    if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
        systemctl stop micro-otter.service || true
        systemctl disable micro-otter.service || true
    fi
fi
