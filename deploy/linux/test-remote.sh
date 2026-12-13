#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/../.." && pwd)"
RUN_BUNDLE="${REPO_ROOT}/dist/kablo-linux-x86_64.run"
TARGET=""
PEER_IP=""
SKIP_BUILD=0

usage() {
    cat <<'EOF'
Usage: test-remote.sh <user@host> [--peer-test <10.99.X.Y>] [--skip-build]

Builds (unless --skip-build), copies dist/kablo-linux-x86_64.run to a unique
mktemp path on <user@host>, installs and runs --verify over ssh -t with
guaranteed remote cleanup, and optionally runs local verify.sh --peer.
EOF
}

if [[ $# -lt 1 ]]; then
    usage >&2
    exit 1
fi

while [[ $# -gt 0 ]]; do
    case "$1" in
        --peer-test)
            if [[ $# -lt 2 ]]; then
                echo "Missing value for --peer-test." >&2
                exit 1
            fi
            PEER_IP="$2"
            shift 2
            ;;
        --skip-build)
            SKIP_BUILD=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        -*)
            echo "Unknown option: $1" >&2
            usage >&2
            exit 1
            ;;
        *)
            if [[ -z "${TARGET}" ]]; then
                TARGET="$1"
                shift
            else
                echo "Unexpected positional argument: $1" >&2
                usage >&2
                exit 1
            fi
            ;;
    esac
done

if [[ -z "${TARGET}" ]]; then
    echo "Missing <user@host> target." >&2
    usage >&2
    exit 1
fi

validate_peer_ip() {
    local ip="$1"
    if [[ ! "${ip}" =~ ^10\.99\.([0-9]{1,3})\.([0-9]{1,3})$ ]]; then
        return 1
    fi
    local o3="${BASH_REMATCH[1]}"
    local o4="${BASH_REMATCH[2]}"
    (( 10#${o3} <= 255 && 10#${o4} <= 255 ))
}

if [[ -n "${PEER_IP}" ]] && ! validate_peer_ip "${PEER_IP}"; then
    echo "Invalid --peer-test address '${PEER_IP}': expected 10.99.x.y." >&2
    exit 1
fi

for cmd in ssh scp; do
    if ! command -v "${cmd}" >/dev/null 2>&1; then
        echo "Missing required tool: ${cmd}" >&2
        exit 1
    fi
done

if [[ "${SKIP_BUILD}" -eq 0 ]]; then
    "${SCRIPT_DIR}/package.sh"
fi

if [[ ! -x "${RUN_BUNDLE}" ]]; then
    echo "Installer bundle not found or not executable: ${RUN_BUNDLE}" >&2
    exit 1
fi

REMOTE_RUN=""
cleanup_remote() {
    if [[ -n "${REMOTE_RUN}" ]]; then
        ssh -o BatchMode=yes "${TARGET}" "rm -f -- ${REMOTE_RUN}" >/dev/null 2>&1 || true
    fi
}
trap cleanup_remote EXIT

echo "Allocating unique temporary path on ${TARGET}..."
REMOTE_RUN="$(ssh "${TARGET}" 'mktemp /tmp/kablo-installer.XXXXXXXXXX.run')"
if [[ ! "${REMOTE_RUN}" =~ ^/tmp/kablo-installer\.[A-Za-z0-9]{10}\.run$ ]]; then
    echo "Unexpected remote mktemp path returned: '${REMOTE_RUN}'" >&2
    REMOTE_RUN=""
    exit 1
fi

echo "Copying ${RUN_BUNDLE} to ${TARGET}:${REMOTE_RUN}..."
scp "${RUN_BUNDLE}" "${TARGET}:${REMOTE_RUN}"

echo "Installing and verifying on ${TARGET}..."
REMOTE_RC=0
ssh -t "${TARGET}" "trap 'rm -f -- ${REMOTE_RUN}' EXIT; chmod 0700 ${REMOTE_RUN} && sudo ${REMOTE_RUN} --verify" || REMOTE_RC=$?
REMOTE_RUN=""

LOCAL_RC=0
if [[ -n "${PEER_IP}" ]]; then
    echo ""
    echo "Running local verification against peer ${PEER_IP}..."
    "${SCRIPT_DIR}/verify.sh" --peer "${PEER_IP}" || LOCAL_RC=$?
fi

echo ""
echo "=== Remote & Local Summary ==="
if [[ "${REMOTE_RC}" -eq 0 ]]; then
    echo "Remote (${TARGET}): PASS"
else
    echo "Remote (${TARGET}): FAIL (exit ${REMOTE_RC})"
fi

if [[ -n "${PEER_IP}" ]]; then
    if [[ "${LOCAL_RC}" -eq 0 ]]; then
        echo "Local  (peer ${PEER_IP}): PASS"
    else
        echo "Local  (peer ${PEER_IP}): FAIL (exit ${LOCAL_RC})"
    fi
fi

if [[ "${REMOTE_RC}" -ne 0 || "${LOCAL_RC}" -ne 0 ]]; then
    exit 1
fi
