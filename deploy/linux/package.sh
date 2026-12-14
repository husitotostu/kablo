#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/../.." && pwd)"
DIST_DIR="${REPO_ROOT}/dist"
OUT_RUN="${DIST_DIR}/kablo-linux-x86_64.run"
OUT_SHA="${DIST_DIR}/kablo-linux-x86_64.run.sha256"
USE_CONTAINER=0

usage() {
    cat <<'EOF'
Usage: package.sh [--container]

Builds Kablo Linux x86_64 release binaries, verifies ELF hardening (Full RELRO,
PIE, NX), and packages a self-verifying installer at dist/kablo-linux-x86_64.run.

Build backend priority:
  1. --container: Ubuntu 22.04 build via podman or docker (glibc 2.35)
  2. cargo-zigbuild + zig (if installed): target x86_64-unknown-linux-gnu.2.31
  3. Local cargo build --release --locked --workspace (warns with max GLIBC_*)
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --container)
            USE_CONTAINER=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            usage >&2
            exit 1
            ;;
    esac
done

for required_cmd in readelf tar gzip sha256sum install mktemp; do
    if ! command -v "${required_cmd}" >/dev/null 2>&1; then
        echo "Missing required packaging tool: ${required_cmd}" >&2
        exit 1
    fi
done

binary_max_glibc() {
    local bin="$1"
    local versions=""
    if command -v readelf >/dev/null 2>&1; then
        versions="$(readelf -Ws --wide "${bin}" 2>/dev/null | grep -oE 'GLIBC_[0-9]+\.[0-9]+(\.[0-9]+)?' || true)"
    elif command -v objdump >/dev/null 2>&1; then
        versions="$(objdump -T "${bin}" 2>/dev/null | grep -oE 'GLIBC_[0-9]+\.[0-9]+(\.[0-9]+)?' || true)"
    fi
    if [[ -n "${versions}" ]]; then
        printf '%s\n' "${versions}" | sed 's/^GLIBC_//' | sort -V | tail -n1
    fi
}

version_gt() {
    local left="$1"
    local right="$2"
    [[ -n "${left}" && -n "${right}" && "${left}" != "${right}" ]] || return 1
    [[ "$(printf '%s\n%s\n' "${left}" "${right}" | sort -V | tail -n1)" == "${left}" ]]
}

verify_elf_hardening() {
    local bin="$1"
    if [[ ! -x "${bin}" ]]; then
        echo "Hardening check failed: binary missing or not executable: ${bin}" >&2
        exit 1
    fi

    local elf_hdr elf_prog elf_dyn
    elf_hdr="$(LC_ALL=C readelf -h "${bin}")"
    elf_prog="$(LC_ALL=C readelf -lW "${bin}")"
    elf_dyn="$(LC_ALL=C readelf -d "${bin}")"

    if ! printf '%s\n' "${elf_hdr}" | grep -qE 'Type:[[:space:]]+DYN' \
        || ! printf '%s\n' "${elf_dyn}" | grep -qE 'FLAGS_1.*PIE'; then
        echo "Hardening check FAILED (missing PIE): ${bin}" >&2
        exit 1
    fi

    if ! printf '%s\n' "${elf_prog}" | grep -q 'GNU_RELRO' \
        || ! printf '%s\n' "${elf_dyn}" | grep -qE 'BIND_NOW|FLAGS_1.*NOW'; then
        echo "Hardening check FAILED (missing Full RELRO): ${bin}" >&2
        exit 1
    fi

    local stack_line
    stack_line="$(printf '%s\n' "${elf_prog}" | grep 'GNU_STACK' | head -n1 || true)"
    if [[ -z "${stack_line}" ]] || ! printf '%s\n' "${stack_line}" | grep -qE '[[:space:]]RW[[:space:]]' \
        || printf '%s\n' "${stack_line}" | grep -qE '[[:space:]]RWE[[:space:]]'; then
        echo "Hardening check FAILED (missing NX stack): ${bin}" >&2
        exit 1
    fi

    echo "ELF hardening OK (Full RELRO + PIE + NX): $(basename "${bin}")"
}

build_in_container() {
    local engine=""
    if command -v podman >/dev/null 2>&1; then
        engine="podman"
    elif command -v docker >/dev/null 2>&1; then
        engine="docker"
    else
        echo "--container requested, but neither podman nor docker is installed." >&2
        exit 1
    fi

    local container_target="${REPO_ROOT}/target/ubuntu2204"
    mkdir -p "${container_target}"
    echo "Building release binaries in ubuntu:22.04 container via ${engine}..."
    "${engine}" run --rm \
        -v "${REPO_ROOT}:/src:Z" \
        -w /src \
        -e CARGO_TARGET_DIR=/src/target/ubuntu2204 \
        ubuntu:22.04 \
        bash -c '
            set -euo pipefail
            export DEBIAN_FRONTEND=noninteractive
            apt-get update -qq
            apt-get install -y -qq --no-install-recommends \
                ca-certificates curl build-essential pkg-config \
                libx11-dev libxkbcommon-dev libgl1-mesa-dev libwayland-dev libdbus-1-dev
            curl --proto "=https" --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
            export PATH="${HOME}/.cargo/bin:${PATH}"
            cargo build --release --locked --workspace
        '
    BIN_DIR="${container_target}/release"
    BUILD_MODE="container-ubuntu-22.04"
}

BIN_DIR=""
BUILD_MODE=""
cd "${REPO_ROOT}"

if [[ "${USE_CONTAINER}" -eq 1 ]]; then
    build_in_container
elif command -v cargo-zigbuild >/dev/null 2>&1 && command -v zig >/dev/null 2>&1; then
    echo "Building portable release binaries via cargo-zigbuild (glibc 2.31)..."
    cargo zigbuild --release --locked --workspace --target x86_64-unknown-linux-gnu.2.31
    BIN_DIR="${REPO_ROOT}/target/x86_64-unknown-linux-gnu/release"
    BUILD_MODE="zigbuild-glibc-2.31"
else
    echo "Building release binaries via local cargo build..."
    cargo build --release --locked --workspace
    BIN_DIR="${REPO_ROOT}/target/release"
    BUILD_MODE="local-host-cargo"
fi

MAX_GLIBC=""
for bin_name in kablo kablo-daemon kablo-gui; do
    bin_path="${BIN_DIR}/${bin_name}"
    verify_elf_hardening "${bin_path}"
    req_glibc="$(binary_max_glibc "${bin_path}")"
    if [[ -n "${req_glibc}" ]]; then
        if [[ -z "${MAX_GLIBC}" ]] || version_gt "${req_glibc}" "${MAX_GLIBC}"; then
            MAX_GLIBC="${req_glibc}"
        fi
    fi
done

if [[ "${BUILD_MODE}" == "local-host-cargo" ]]; then
    cat >&2 <<EOF
WARNING: Built with local host toolchain (cargo-zigbuild/zig not installed and --container not used).
         Highest required symbol version across binaries: GLIBC_${MAX_GLIBC:-unknown}
         Target hosts with older glibc will reject this bundle during pre-install ldd/GLIBC verification.
         For portable glibc 2.31/2.35 builds, install cargo-zigbuild + zig or re-run with --container.
EOF
else
    echo "Build mode: ${BUILD_MODE} (highest required GLIBC_${MAX_GLIBC:-unknown})"
fi

STAGE_DIR="$(mktemp -d -t kablo-pkg.XXXXXXXXXX)"
chmod 0700 "${STAGE_DIR}"
cleanup() {
    rm -rf -- "${STAGE_DIR}"
}
trap cleanup EXIT

install -d -m 0755 "${STAGE_DIR}/bin"
install -m 0755 "${BIN_DIR}/kablo" "${STAGE_DIR}/bin/kablo"
install -m 0755 "${BIN_DIR}/kablo-daemon" "${STAGE_DIR}/bin/kablo-daemon"
install -m 0755 "${BIN_DIR}/kablo-gui" "${STAGE_DIR}/bin/kablo-gui"
install -m 0644 "${SCRIPT_DIR}/kablo.service" "${STAGE_DIR}/kablo.service"
install -m 0644 "${SCRIPT_DIR}/kablo.desktop" "${STAGE_DIR}/kablo.desktop"
install -m 0644 "${SCRIPT_DIR}/kablo.png" "${STAGE_DIR}/kablo.png"
install -m 0755 "${SCRIPT_DIR}/install.sh" "${STAGE_DIR}/install.sh"
install -m 0755 "${SCRIPT_DIR}/uninstall.sh" "${STAGE_DIR}/uninstall.sh"
install -m 0755 "${SCRIPT_DIR}/verify.sh" "${STAGE_DIR}/verify.sh"

(
    cd "${STAGE_DIR}"
    sha256sum \
        bin/kablo \
        bin/kablo-daemon \
        bin/kablo-gui \
        kablo.service \
        kablo.desktop \
        kablo.png \
        install.sh \
        uninstall.sh \
        verify.sh > SHA256SUMS
    chmod 0644 SHA256SUMS
)

PAYLOAD_TGZ="${STAGE_DIR}/payload.tar.gz"
tar --owner=0 --group=0 -C "${STAGE_DIR}" -czf "${PAYLOAD_TGZ}" \
    bin/kablo \
    bin/kablo-daemon \
    bin/kablo-gui \
    kablo.service \
    kablo.desktop \
    kablo.png \
    install.sh \
    uninstall.sh \
    verify.sh \
    SHA256SUMS

install -d -m 0755 "${DIST_DIR}"
TMP_RUN="${STAGE_DIR}/kablo-linux-x86_64.run"

cat <<'EOF' > "${TMP_RUN}"
#!/usr/bin/env bash
set -euo pipefail

CHECK_ONLY=0
RUN_VERIFY=0

usage() {
    cat <<'USAGE'
Usage:
  sudo ./kablo-linux-x86_64.run [--verify]
  ./kablo-linux-x86_64.run --check-only

Options:
  --check-only  Verify embedded SHA256SUMS and target ldd/GLIBC compatibility without installing (no root required).
  --verify      Run bundled verify.sh after installation.
  -h, --help    Show this help message.
USAGE
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --check-only)
            CHECK_ONLY=1
            shift
            ;;
        --verify)
            RUN_VERIFY=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            usage >&2
            exit 1
            ;;
    esac
done

if [[ "${CHECK_ONLY}" -eq 0 && "${EUID}" -ne 0 ]]; then
    echo "Installation requires root privileges. Run: sudo $0" >&2
    echo "For unprivileged self-verification, run: $0 --check-only" >&2
    exit 1
fi

for cmd in awk tail tar gzip sha256sum ldd mktemp; do
    if ! command -v "${cmd}" >/dev/null 2>&1; then
        echo "Missing required system tool: ${cmd}" >&2
        exit 1
    fi
done

MARKER="__KABLO_PAYLOAD_""BELOW__"
PAYLOAD_LINE="$(awk -v m="${MARKER}" '$0 == m { print NR + 1; exit 0 }' "$0")"
if [[ -z "${PAYLOAD_LINE}" ]]; then
    echo "Corrupted installer: payload marker not found." >&2
    exit 1
fi

EXTRACT_DIR="$(mktemp -d /tmp/kablo-install.XXXXXXXXXX)"
chmod 0700 "${EXTRACT_DIR}"
cleanup() {
    rm -rf -- "${EXTRACT_DIR}"
}
trap cleanup EXIT

tail -n +"${PAYLOAD_LINE}" "$0" | tar -xz --no-same-owner -C "${EXTRACT_DIR}"

echo "Verifying embedded file checksums..."
(
    cd "${EXTRACT_DIR}"
    sha256sum -c SHA256SUMS
)

host_glibc_version() {
    local first_line=""
    first_line="$(ldd --version 2>&1 | head -n1 || true)"
    if [[ "${first_line}" =~ ([0-9]+\.[0-9]+(\.[0-9]+)?)[[:space:]]*$ ]]; then
        printf '%s\n' "${BASH_REMATCH[1]}"
    fi
}

binary_max_glibc() {
    local bin="$1"
    local versions=""
    if command -v readelf >/dev/null 2>&1; then
        versions="$(readelf -Ws --wide "${bin}" 2>/dev/null | grep -oE 'GLIBC_[0-9]+\.[0-9]+(\.[0-9]+)?' || true)"
    elif command -v objdump >/dev/null 2>&1; then
        versions="$(objdump -T "${bin}" 2>/dev/null | grep -oE 'GLIBC_[0-9]+\.[0-9]+(\.[0-9]+)?' || true)"
    fi
    if [[ -n "${versions}" ]]; then
        printf '%s\n' "${versions}" | sed 's/^GLIBC_//' | sort -V | tail -n1
    fi
}

version_gt() {
    local left="$1"
    local right="$2"
    [[ -n "${left}" && -n "${right}" && "${left}" != "${right}" ]] || return 1
    [[ "$(printf '%s\n%s\n' "${left}" "${right}" | sort -V | tail -n1)" == "${left}" ]]
}

echo "Checking dynamic library and GLIBC compatibility..."
HOST_GLIBC="$(host_glibc_version)"
HIGHEST_REQ=""
COMPAT_FAILED=0

for bin_name in kablo kablo-daemon kablo-gui; do
    bin_path="${EXTRACT_DIR}/bin/${bin_name}"
    if [[ ! -x "${bin_path}" ]]; then
        echo "ERROR: Extracted binary missing or not executable: ${bin_name}" >&2
        COMPAT_FAILED=1
        continue
    fi
    ldd_rc=0
    ldd_out="$(LC_ALL=C ldd "${bin_path}" 2>&1)" || ldd_rc=$?
    if [[ "${ldd_rc}" -ne 0 ]] || printf '%s\n' "${ldd_out}" | grep -qE "not found|version ['\`]GLIBC_"; then
        echo "ERROR: Library/GLIBC incompatibility in ${bin_name}:" >&2
        printf '%s\n' "${ldd_out}" | grep -E "not found|version ['\`]GLIBC_" >&2 || printf '%s\n' "${ldd_out}" >&2
        COMPAT_FAILED=1
        continue
    fi
    req_glibc="$(binary_max_glibc "${bin_path}")"
    if [[ -n "${req_glibc}" ]]; then
        if [[ -z "${HIGHEST_REQ}" ]] || version_gt "${req_glibc}" "${HIGHEST_REQ}"; then
            HIGHEST_REQ="${req_glibc}"
        fi
        if [[ -n "${HOST_GLIBC}" ]] && version_gt "${req_glibc}" "${HOST_GLIBC}"; then
            echo "ERROR: ${bin_name} requires GLIBC_${req_glibc}, but this host provides glibc ${HOST_GLIBC}." >&2
            COMPAT_FAILED=1
        fi
    fi
done

if [[ "${COMPAT_FAILED}" -ne 0 ]]; then
    echo "Pre-install compatibility check FAILED. System was not modified." >&2
    exit 1
fi

echo "Compatibility OK (max required GLIBC_${HIGHEST_REQ:-unknown}, host glibc ${HOST_GLIBC:-unknown})."

if [[ "${CHECK_ONLY}" -eq 1 ]]; then
    echo "Self-verification PASSED (--check-only)."
    exit 0
fi

"${EXTRACT_DIR}/install.sh"

if [[ "${RUN_VERIFY}" -eq 1 ]]; then
    "${EXTRACT_DIR}/verify.sh"
fi

exit 0
__KABLO_PAYLOAD_BELOW__
EOF

cat "${PAYLOAD_TGZ}" >> "${TMP_RUN}"
chmod 0755 "${TMP_RUN}"
mv -f "${TMP_RUN}" "${OUT_RUN}"

(
    cd "${DIST_DIR}"
    sha256sum "$(basename "${OUT_RUN}")" > "$(basename "${OUT_SHA}")"
)

echo "Packaged installer: ${OUT_RUN}"
echo "SHA-256 checksum:   ${OUT_SHA}"
cat "${OUT_SHA}"
