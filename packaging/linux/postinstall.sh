#!/bin/sh
set -eu

if command -v systemd-sysusers >/dev/null 2>&1; then
    systemd-sysusers /usr/lib/sysusers.d/micro-otter.conf
fi

if command -v systemd-tmpfiles >/dev/null 2>&1; then
    systemd-tmpfiles --create /usr/lib/tmpfiles.d/micro-otter.conf
elif getent passwd micro-otter >/dev/null 2>&1 && getent group micro-otter >/dev/null 2>&1; then
    if [ -d /etc/micro-otter ]; then
        chown root:micro-otter /etc/micro-otter
        chmod 0750 /etc/micro-otter
    fi
    for path in \
        /etc/micro-otter/config.json \
        /etc/micro-otter/config.json.password \
        /etc/micro-otter/password.txt \
        /etc/micro-otter/password
    do
        if [ -f "${path}" ]; then
            chown root:micro-otter "${path}"
            chmod 0640 "${path}"
        fi
    done
    mkdir -p /var/lib/micro-otter
    chown -R micro-otter:micro-otter /var/lib/micro-otter
    chmod 0700 /var/lib/micro-otter
fi

if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload || true
fi
