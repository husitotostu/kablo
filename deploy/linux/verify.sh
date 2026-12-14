#!/usr/bin/env bash
set -euo pipefail

BIN_DIR="/usr/local/bin"
PEER_IP=""
PASS_COUNT=0
FAIL_COUNT=0
SKIP_COUNT=0
declare -a RESULT_STATUS=()
declare -a RESULT_NAME=()
declare -a RESULT_DETAIL=()

usage() {
    cat <<'EOF'
Usage: verify.sh [--peer <10.99.X.Y>] [--bin-dir <dir>]

Runs local Kablo installation, service security, networking, and binary
compatibility checks, printing a PASS / FAIL / SKIP summary table.
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --peer)
            if [[ $# -lt 2 ]]; then
                echo "Missing value for --peer." >&2
                exit 1
            fi
            PEER_IP="$2"
            shift 2
            ;;
        --bin-dir)
            if [[ $# -lt 2 ]]; then
                echo "Missing value for --bin-dir." >&2
                exit 1
            fi
            BIN_DIR="$2"
            shift 2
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
    echo "Invalid --peer address '${PEER_IP}': expected a 10.99.x.y IPv4 address." >&2
    exit 1
fi

record_result() {
    local status="$1"
    local name="$2"
    local detail="$3"
    RESULT_STATUS+=("${status}")
    RESULT_NAME+=("${name}")
    RESULT_DETAIL+=("${detail}")
    case "${status}" in
        PASS) PASS_COUNT=$((PASS_COUNT + 1)) ;;
        FAIL) FAIL_COUNT=$((FAIL_COUNT + 1)) ;;
        SKIP) SKIP_COUNT=$((SKIP_COUNT + 1)) ;;
    esac
}

host_glibc_version() {
    local first_line=""
    first_line="$(LC_ALL=C ldd --version 2>&1 | head -n1 || true)"
    if [[ "${first_line}" =~ ([0-9]+\.[0-9]+(\.[0-9]+)?)[[:space:]]*$ ]]; then
        printf '%s\n' "${BASH_REMATCH[1]}"
    fi
}

binary_max_glibc() {
    local bin="$1"
    local versions=""
    if command -v readelf >/dev/null 2>&1; then
        versions="$(LC_ALL=C readelf -Ws --wide "${bin}" 2>/dev/null | grep -oE 'GLIBC_[0-9]+\.[0-9]+(\.[0-9]+)?' || true)"
    elif command -v objdump >/dev/null 2>&1; then
        versions="$(LC_ALL=C objdump -T "${bin}" 2>/dev/null | grep -oE 'GLIBC_[0-9]+\.[0-9]+(\.[0-9]+)?' || true)"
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

check_binaries_ldd_and_glibc() {
    local host_glibc=""
    host_glibc="$(host_glibc_version)"
    local highest_req=""
    local errors=()
    local bin_name bin_path ldd_out ldd_rc req_glibc

    for bin_name in kablo kablo-daemon kablo-gui; do
        bin_path="${BIN_DIR}/${bin_name}"
        if [[ ! -x "${bin_path}" ]]; then
            errors+=("${bin_name}: missing or not executable at ${bin_path}")
            continue
        fi
        ldd_rc=0
        ldd_out="$(LC_ALL=C ldd "${bin_path}" 2>&1)" || ldd_rc=$?
        if [[ "${ldd_rc}" -ne 0 ]] || printf '%s\n' "${ldd_out}" | grep -qE "not found|version ['\`]GLIBC_"; then
            local first_err
            first_err="$(printf '%s\n' "${ldd_out}" | grep -E "not found|version ['\`]GLIBC_" | head -n1 || true)"
            if [[ -z "${first_err}" ]]; then
                first_err="ldd exited ${ldd_rc}"
            fi
            errors+=("${bin_name}: ${first_err}")
            continue
        fi
        req_glibc="$(binary_max_glibc "${bin_path}")"
        if [[ -n "${req_glibc}" ]]; then
            if [[ -z "${highest_req}" ]] || version_gt "${req_glibc}" "${highest_req}"; then
                highest_req="${req_glibc}"
            fi
            if [[ -n "${host_glibc}" ]] && version_gt "${req_glibc}" "${host_glibc}"; then
                errors+=("${bin_name}: requires GLIBC_${req_glibc} > host glibc ${host_glibc}")
            fi
        fi
    done

    if [[ "${#errors[@]}" -eq 0 ]]; then
        record_result "PASS" "Binaries ldd & GLIBC" "all 3 OK (max GLIBC_${highest_req:-unknown} <= host ${host_glibc:-unknown})"
    else
        local joined
        joined="$(IFS='; '; echo "${errors[*]}")"
        record_result "FAIL" "Binaries ldd & GLIBC" "${joined}"
    fi
}

check_polkit_rule_file() {
    local rule="/etc/polkit-1/rules.d/50-kablo.rules"
    if [[ ! -f "${rule}" ]]; then
        record_result "FAIL" "Polkit rule file" "${rule} not found"
        return
    fi
    local mode
    mode="$(stat -c '%a' "${rule}" 2>/dev/null || echo "")"
    if [[ "${mode}" != "644" ]]; then
        record_result "FAIL" "Polkit rule file" "${rule} mode is ${mode:-unknown} (expected 644)"
        return
    fi
    if grep -q 'org.freedesktop.systemd1.manage-units' "${rule}" && grep -q 'kablo.service' "${rule}"; then
        record_result "PASS" "Polkit rule file" "${rule} (0644, scoped to kablo.service)"
    else
        record_result "FAIL" "Polkit rule file" "${rule} missing expected kablo.service rule"
    fi
}

STARTED_FOR_VERIFY=0
POLKIT_START_OK=0
POLKIT_STOP_TEST_NEEDED=0

cleanup_service_state() {
    if [[ "${STARTED_FOR_VERIFY}" -eq 1 ]]; then
        if [[ "${EUID}" -eq 0 ]]; then
            systemctl stop kablo.service >/dev/null 2>&1 || true
        else
            systemctl --no-ask-password stop kablo.service >/dev/null 2>&1 || true
        fi
    fi
}
trap cleanup_service_state EXIT

wait_for_service_ready() {
    local attempts=30
    while (( attempts > 0 )); do
        if systemctl is-active --quiet kablo.service && ip link show dev kablo0 >/dev/null 2>&1; then
            return 0
        fi
        sleep 0.1
        attempts=$((attempts - 1))
    done
    return 1
}

prepare_service_and_polkit_check() {
    local was_active=0
    if systemctl is-active --quiet kablo.service; then
        was_active=1
    fi

    if [[ "${EUID}" -eq 0 || -n "${SSH_CONNECTION:-}" ]]; then
        record_result "SKIP" "Polkit passwordless start/stop" "run in a local desktop session"
        if [[ "${was_active}" -eq 0 && "${EUID}" -eq 0 ]]; then
            if systemctl start kablo.service >/dev/null 2>&1; then
                STARTED_FOR_VERIFY=1
                wait_for_service_ready || true
            fi
        fi
        return
    fi

    if [[ "${was_active}" -eq 1 ]]; then
        if systemctl --no-ask-password stop kablo.service >/dev/null 2>&1 \
            && systemctl --no-ask-password start kablo.service >/dev/null 2>&1; then
            wait_for_service_ready || true
            record_result "PASS" "Polkit passwordless start/stop" "systemctl --no-ask-password stop & start succeeded"
        else
            record_result "FAIL" "Polkit passwordless start/stop" "systemctl --no-ask-password failed (check kablo group / local session)"
        fi
    else
        if systemctl --no-ask-password start kablo.service >/dev/null 2>&1; then
            STARTED_FOR_VERIFY=1
            POLKIT_START_OK=1
            POLKIT_STOP_TEST_NEEDED=1
            wait_for_service_ready || true
        else
            record_result "FAIL" "Polkit passwordless start/stop" "systemctl --no-ask-password start failed (check kablo group / local session)"
        fi
    fi
}

check_main_pid_and_caps() {
    if ! systemctl is-active --quiet kablo.service; then
        record_result "FAIL" "Daemon User & Capabilities" "kablo.service is not active"
        return
    fi
    local pid unit_user kablo_uid
    pid="$(systemctl show -p MainPID --value kablo.service 2>/dev/null || echo 0)"
    unit_user="$(systemctl show -p User --value kablo.service 2>/dev/null || echo "")"
    kablo_uid="$(id -u kablo 2>/dev/null || echo "")"

    if [[ -z "${pid}" || "${pid}" == "0" || ! -r "/proc/${pid}/status" ]]; then
        record_result "FAIL" "Daemon User & Capabilities" "cannot read /proc/${pid:-0}/status"
        return
    fi

    local proc_uid cap_eff cap_prm
    proc_uid="$(awk '/^Uid:/ { print $2 }' "/proc/${pid}/status")"
    cap_eff="$(awk '/^CapEff:/ { print $2 }' "/proc/${pid}/status")"
    cap_prm="$(awk '/^CapPrm:/ { print $2 }' "/proc/${pid}/status")"

    if [[ "${unit_user}" == "kablo" && "${proc_uid}" == "${kablo_uid}" \
        && "${cap_eff}" == "0000000000000000" && "${cap_prm}" == "0000000000000000" ]]; then
        record_result "PASS" "Daemon User & Capabilities" "PID=${pid} User=kablo CapEff=${cap_eff} CapPrm=${cap_prm}"
    else
        record_result "FAIL" "Daemon User & Capabilities" "PID=${pid} User=${unit_user}(uid=${proc_uid}/${kablo_uid}) CapEff=${cap_eff} CapPrm=${cap_prm}"
    fi
}

check_kablo0_and_routing() {
    local addr_line
    addr_line="$(ip -4 -o addr show dev kablo0 2>/dev/null || true)"
    if [[ ! "${addr_line}" =~ inet[[:space:]]+(10\.99\.[0-9]+\.[0-9]+/16) ]]; then
        record_result "FAIL" "kablo0 & host-only route" "kablo0 missing 10.99.x.y/16 address"
        return
    fi
    local local_cidr="${BASH_REMATCH[1]}"

    local routes extra_routes default_routes
    routes="$(ip -4 route show dev kablo0 2>/dev/null || true)"
    extra_routes="$(printf '%s\n' "${routes}" | grep -vE '^(10\.99\.0\.0/16[[:space:]]|$)' || true)"
    default_routes="$(ip -4 route show default 2>/dev/null || true)"

    if [[ -z "${routes}" || -n "${extra_routes}" ]] || printf '%s\n' "${default_routes}" | grep -q 'dev kablo0'; then
        record_result "FAIL" "kablo0 & host-only route" "unexpected route on kablo0 (${routes})"
        return
    fi

    local kablo_fwd global_fwd
    kablo_fwd="$(cat /proc/sys/net/ipv4/conf/kablo0/forwarding 2>/dev/null || echo "")"
    global_fwd="$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null || echo "")"
    if [[ "${kablo_fwd}" != "0" ]]; then
        record_result "FAIL" "kablo0 & host-only route" "kablo0 forwarding=${kablo_fwd:-unknown} (expected 0)"
        return
    fi

    if [[ "${global_fwd}" != "0" ]]; then
        record_result "PASS" "kablo0 & host-only route" "${local_cidr}, route=10.99.0.0/16 only, kablo0/forwarding=0 (host ip_forward=${global_fwd})"
    else
        record_result "PASS" "kablo0 & host-only route" "${local_cidr}, route=10.99.0.0/16 only, ip_forward=0"
    fi
}

check_runtime_dir_and_sockets() {
    if [[ ! -d /run/kablo ]]; then
        record_result "FAIL" "/run/kablo & sockets" "/run/kablo does not exist"
        return
    fi
    local dir_stat
    dir_stat="$(stat -c '%a %U:%G' /run/kablo 2>/dev/null || echo "")"
    if [[ "${dir_stat}" != "750 kablo:kablo" ]]; then
        record_result "FAIL" "/run/kablo & sockets" "/run/kablo is '${dir_stat}' (expected '750 kablo:kablo')"
        return
    fi

    local sock sock_stat
    for sock in /run/kablo/control.sock /run/kablo/gui.sock; do
        if [[ ! -S "${sock}" ]]; then
            if [[ "${EUID}" -ne 0 ]] && ! id -Gn | tr ' ' '\n' | grep -qx 'kablo'; then
                record_result "FAIL" "/run/kablo & sockets" "cannot access ${sock} (user not active in kablo group)"
            else
                record_result "FAIL" "/run/kablo & sockets" "${sock} missing or not a socket"
            fi
            return
        fi
        sock_stat="$(stat -c '%a %U:%G' "${sock}" 2>/dev/null || echo "")"
        if [[ "${sock_stat}" != "660 kablo:kablo" ]]; then
            record_result "FAIL" "/run/kablo & sockets" "${sock} is '${sock_stat}' (expected '660 kablo:kablo')"
            return
        fi
    done

    record_result "PASS" "/run/kablo & sockets" "/run/kablo (0750) and control/gui sockets (0660) kablo:kablo"
}

check_peer_connectivity() {
    local peer="$1"
    if ping -c 4 -W 2 "${peer}" >/dev/null 2>&1; then
        record_result "PASS" "Peer ping (${peer})" "4 packets succeeded"
    else
        record_result "FAIL" "Peer ping (${peer})" "ping -c 4 failed"
    fi

    if ping -M do -s 1252 -c 4 -W 2 "${peer}" >/dev/null 2>&1; then
        record_result "PASS" "Peer MTU/DF (${peer})" "1252-byte DF payload (1280 IPv4 MTU) succeeded"
    else
        record_result "FAIL" "Peer MTU/DF (${peer})" "ping -M do -s 1252 -c 4 failed"
    fi

    local inet_route
    inet_route="$(ip route get 1.1.1.1 2>/dev/null | head -n1 || true)"
    if [[ -n "${inet_route}" ]] && ! printf '%s\n' "${inet_route}" | grep -q 'dev kablo0'; then
        record_result "PASS" "Internet route isolation" "1.1.1.1 does not traverse kablo0"
    else
        record_result "FAIL" "Internet route isolation" "unexpected route for 1.1.1.1: ${inet_route:-none}"
    fi

    local open_ports=()
    local port
    for port in 22 445 3389; do
        if timeout 2 bash -c 'exec 3<>"/dev/tcp/$1/$2"' _ "${peer}" "${port}" >/dev/null 2>&1; then
            open_ports+=("${port}")
        fi
    done
    if [[ "${#open_ports[@]}" -eq 0 ]]; then
        record_result "PASS" "Peer sensitive ports (${peer})" "ports 22, 445, 3389 refused/blocked"
    else
        record_result "FAIL" "Peer sensitive ports (${peer})" "unexpectedly open ports: ${open_ports[*]}"
    fi
}

finish_polkit_stop_check() {
    if [[ "${POLKIT_STOP_TEST_NEEDED}" -eq 1 ]]; then
        if systemctl --no-ask-password stop kablo.service >/dev/null 2>&1; then
            STARTED_FOR_VERIFY=0
            if [[ "${POLKIT_START_OK}" -eq 1 ]]; then
                record_result "PASS" "Polkit passwordless start/stop" "systemctl --no-ask-password start & stop succeeded"
            fi
        else
            record_result "FAIL" "Polkit passwordless start/stop" "systemctl --no-ask-password stop failed"
        fi
    fi
}

check_binaries_ldd_and_glibc
check_polkit_rule_file
prepare_service_and_polkit_check
check_main_pid_and_caps
check_kablo0_and_routing
check_runtime_dir_and_sockets
if [[ -n "${PEER_IP}" ]]; then
    check_peer_connectivity "${PEER_IP}"
fi
finish_polkit_stop_check

printf '\n%-8s | %-34s | %s\n' "STATUS" "CHECK" "DETAILS"
printf '%-8s-+-%-34s-+-%s\n' "--------" "----------------------------------" "----------------------------------------"
for i in "${!RESULT_STATUS[@]}"; do
    printf '%-8s | %-34s | %s\n' "${RESULT_STATUS[$i]}" "${RESULT_NAME[$i]}" "${RESULT_DETAIL[$i]}"
done
printf '\nSummary: %d PASS, %d FAIL, %d SKIP\n' "${PASS_COUNT}" "${FAIL_COUNT}" "${SKIP_COUNT}"

if [[ "${FAIL_COUNT}" -gt 0 ]]; then
    exit 1
fi
