#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
    echo "install.sh must be run as root (e.g. sudo ./deploy/linux/install.sh)." >&2
    exit 1
fi

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/../.." && pwd)"

if [[ -x "${SCRIPT_DIR}/bin/kablo-daemon" && -x "${SCRIPT_DIR}/bin/kablo-gui" && -x "${SCRIPT_DIR}/bin/kablo" ]]; then
    BIN_DIR="${SCRIPT_DIR}/bin"
elif [[ -x "${SCRIPT_DIR}/kablo-daemon" && -x "${SCRIPT_DIR}/kablo-gui" && -x "${SCRIPT_DIR}/kablo" ]]; then
    BIN_DIR="${SCRIPT_DIR}"
elif [[ -x "${REPO_ROOT}/release/linux/kablo-daemon" && -x "${REPO_ROOT}/release/linux/kablo-gui" && -x "${REPO_ROOT}/release/linux/kablo" ]]; then
    BIN_DIR="${REPO_ROOT}/release/linux"
elif [[ -x "${REPO_ROOT}/target/release/kablo-daemon" && -x "${REPO_ROOT}/target/release/kablo-gui" && -x "${REPO_ROOT}/target/release/kablo" ]]; then
    BIN_DIR="${REPO_ROOT}/target/release"
elif [[ -x "${REPO_ROOT}/target/release-fast/kablo-daemon" && -x "${REPO_ROOT}/target/release-fast/kablo-gui" && -x "${REPO_ROOT}/target/release-fast/kablo" ]]; then
    BIN_DIR="${REPO_ROOT}/target/release-fast"
else
    echo "Release binaries not found. Run ./build or cargo build --release --locked --workspace first." >&2
    exit 1
fi

if ! getent group kablo >/dev/null 2>&1; then
    groupadd --system kablo
fi

if ! id -u kablo >/dev/null 2>&1; then
    NOLOGIN_SHELL="/usr/sbin/nologin"
    if [[ ! -x "${NOLOGIN_SHELL}" ]]; then
        NOLOGIN_SHELL="/sbin/nologin"
    fi
    useradd --system --gid kablo --no-create-home --home-dir /nonexistent --shell "${NOLOGIN_SHELL}" kablo
fi

if [[ -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]]; then
    usermod -aG kablo "${SUDO_USER}"
fi

# Clean up any legacy socket-activation, tmpfiles.d, or boot-enabled units.
systemctl stop kablo.socket 2>/dev/null || true
systemctl disable kablo.socket 2>/dev/null || true
systemctl disable kablo.service 2>/dev/null || true
systemctl stop kablo.service 2>/dev/null || true
rm -f /etc/systemd/system/kablo.socket \
      /etc/tmpfiles.d/kablo.conf \
      /etc/tmpfiles.d/kablo-tmpfiles.conf

install -d -m 0755 /usr/local/bin /etc/systemd/system /usr/share/applications /etc/polkit-1/rules.d /usr/share/icons/hicolor/32x32/apps
install -m 0755 "${BIN_DIR}/kablo" /usr/local/bin/kablo
install -m 0755 "${BIN_DIR}/kablo-daemon" /usr/local/bin/kablo-daemon
install -m 0755 "${BIN_DIR}/kablo-gui" /usr/local/bin/kablo-gui
if [[ -f "${SCRIPT_DIR}/verify.sh" ]]; then
    install -m 0755 "${SCRIPT_DIR}/verify.sh" /usr/local/bin/kablo-verify
fi
if [[ -f "${SCRIPT_DIR}/uninstall.sh" ]]; then
    install -m 0755 "${SCRIPT_DIR}/uninstall.sh" /usr/local/bin/kablo-uninstall
fi
install -m 0644 "${SCRIPT_DIR}/kablo.service" /etc/systemd/system/kablo.service
install -m 0644 "${SCRIPT_DIR}/kablo.desktop" /usr/share/applications/kablo.desktop
install -m 0644 "${SCRIPT_DIR}/kablo.png" /usr/share/icons/hicolor/32x32/apps/kablo.png

cat <<'EOF' > /etc/polkit-1/rules.d/50-kablo.rules
polkit.addRule(function(action, subject) {
    if (action.id === "org.freedesktop.systemd1.manage-units" &&
        action.lookup("unit") === "kablo.service" &&
        subject.local &&
        subject.active &&
        subject.isInGroup("kablo")) {
        var verb = action.lookup("verb");
        if (verb === "start" || verb === "stop") {
            return polkit.Result.YES;
        }
    }
});
EOF
chmod 0644 /etc/polkit-1/rules.d/50-kablo.rules

if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database /usr/share/applications >/dev/null 2>&1 || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor >/dev/null 2>&1 || true
fi

systemctl daemon-reload

echo "Kablo installed. kablo.service is on-demand and not enabled at boot."
if [[ -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]]; then
    echo "User '${SUDO_USER}' was added to the 'kablo' group; log out and back in for group membership to take effect."
fi
