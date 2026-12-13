#!/bin/sh
set -eu

systemd-sysusers /usr/lib/sysusers.d/micro-otter.conf
systemd-tmpfiles --create /usr/lib/tmpfiles.d/micro-otter.conf
