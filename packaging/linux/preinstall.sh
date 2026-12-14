#!/bin/sh
set -eu

# Ensure the micro-otter system user and group exist before package files are unpacked
# so dpkg/rpm can apply root:micro-otter and micro-otter:micro-otter ownership directly.
if ! getent group micro-otter >/dev/null 2>&1 || ! getent passwd micro-otter >/dev/null 2>&1; then
    if command -v systemd-sysusers >/dev/null 2>&1; then
        systemd-sysusers - <<'EOF'
u micro-otter - "OTserver Micro-Otter inventory agent" /var/lib/micro-otter /usr/sbin/nologin
EOF
    else
        if ! getent group micro-otter >/dev/null 2>&1 && command -v groupadd >/dev/null 2>&1; then
            groupadd --system micro-otter
        fi
        if ! getent passwd micro-otter >/dev/null 2>&1 && command -v useradd >/dev/null 2>&1; then
            useradd --system --gid micro-otter --home-dir /var/lib/micro-otter --no-create-home --shell /usr/sbin/nologin --comment "OTserver Micro-Otter inventory agent" micro-otter
        fi
    fi
fi
