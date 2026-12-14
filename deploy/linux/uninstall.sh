#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat <<'EOF'
Usage: uninstall.sh [--purge]

Removes Kablo binaries, the systemd unit, desktop entry, icon, Polkit rule, and
runtime state. /var/lib/kablo and the 'kablo' service user/group are preserved
by default.

  --purge   Also delete /var/lib/kablo (identity and peer trust records) and
            the 'kablo' service user/group. This is irreversible.
EOF
}

purge=0
for argument in "$@"; do
    case "${argument}" in
        --purge) purge=1 ;;
        -h|--help) usage; exit 0 ;;
        *)
            echo "Unknown option: ${argument}" >&2
            usage >&2
            exit 2
            ;;
    esac
done

if [[ "${EUID}" -ne 0 ]]; then
    echo "uninstall.sh must be run as root (e.g. sudo ./deploy/linux/uninstall.sh)." >&2
    exit 1
fi

systemctl disable --now kablo.service 2>/dev/null || true
systemctl disable --now kablo.socket 2>/dev/null || true
systemctl reset-failed kablo.service 2>/dev/null || true

rm -f /etc/systemd/system/kablo.service \
      /etc/systemd/system/kablo.socket \
      /etc/systemd/system/multi-user.target.wants/kablo.service \
      /etc/tmpfiles.d/kablo.conf \
      /etc/tmpfiles.d/kablo-tmpfiles.conf \
      /etc/polkit-1/rules.d/50-kablo.rules \
      /etc/polkit-1/localauthority/50-local.d/50-kablo.pkla \
      /usr/share/applications/kablo.desktop \
      /usr/share/icons/hicolor/32x32/apps/kablo.png \
      /usr/local/bin/kablo \
      /usr/local/bin/kablo-daemon \
      /usr/local/bin/kablo-gui \
      /usr/local/bin/kablo-verify \
      /usr/local/bin/kablo-uninstall

rm -rf /run/kablo
ip link delete kablo0 2>/dev/null || true

if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database /usr/share/applications >/dev/null 2>&1 || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor >/dev/null 2>&1 || true
fi

systemctl daemon-reload

echo "Kablo binaries, systemd service, desktop entry, icon, Polkit rule, and runtime directory removed."

if [[ "${purge}" -eq 1 ]]; then
    rm -rf /var/lib/kablo
    if getent passwd kablo >/dev/null 2>&1; then
        userdel kablo 2>/dev/null || echo "Warning: could not delete the 'kablo' user (it may still have running processes)." >&2
    fi
    if getent group kablo >/dev/null 2>&1; then
        groupdel kablo 2>/dev/null || echo "Warning: could not delete the 'kablo' group." >&2
    fi
    echo "State directory /var/lib/kablo and the 'kablo' service user/group were removed."
else
    echo "State directory /var/lib/kablo was preserved; run with --purge to erase identity and peer trust records."
    echo "The 'kablo' service user/group and your group membership were preserved for that state directory."
fi
