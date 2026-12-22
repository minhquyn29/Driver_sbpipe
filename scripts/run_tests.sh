#!/usr/bin/env bash
set -u

if [ "${EUID}" -ne 0 ]; then
    echo "Hay chay script bang sudo: sudo $0 [sbpipe.ko] [test_sbpipe] [stress_secs]"
    exit 2
fi

KO_PATH="${1:-./sbpipe.ko}"
TEST_BIN="${2:-./test_sbpipe}"
STRESS_SECS="${3:-60}"
LOG_DIR="./logs"
TS="$(date +%Y%m%d_%H%M%S)"
mkdir -p "${LOG_DIR}"
RUN_LOG="${LOG_DIR}/test_run_${TS}.log"
DMESG_BEFORE="${LOG_DIR}/dmesg_before_${TS}.log"
DMESG_AFTER="${LOG_DIR}/dmesg_after_${TS}.log"
DMESG_NEW="${LOG_DIR}/dmesg_new_${TS}.log"

exec > >(tee "${RUN_LOG}") 2>&1

PASS_CNT=0
FAIL_CNT=0

echo "=== SBPIPE TEST SUITE ==="
echo "Date      : $(date -Is)"
echo "Kernel    : $(uname -r)"
echo "Arch/CPU  : $(uname -m), nproc=$(nproc)"
echo "Module    : ${KO_PATH}"
echo "Test bin  : ${TEST_BIN}"
echo "Stress    : 4W/4R x ${STRESS_SECS}s"
echo "========================="

if [ ! -f "${KO_PATH}" ] || [ ! -x "${TEST_BIN}" ]; then
    echo "[ERROR] Khong tim thay ${KO_PATH} hoac ${TEST_BIN}"
    exit 2
fi

run_case() {
    local id="$1"
    local desc="$2"
    shift 2
    echo
    echo "--- [${id}] ${desc} ---"
    if "$@"; then
        echo "[PASS] ${id}: ${desc}"
        PASS_CNT=$((PASS_CNT + 1))
    else
        local rc=$?
        echo "[FAIL] ${id}: ${desc} (exit=${rc})"
        FAIL_CNT=$((FAIL_CNT + 1))
    fi
}

cleanup_mod() {
    if grep -q '^sbpipe ' /proc/modules; then
        rmmod sbpipe >/dev/null 2>&1 || true
    fi
}

# Luu snapshot dmesg truoc khi chay
dmesg > "${DMESG_BEFORE}"
cleanup_mod

# TC01a: mac dinh capacity=4096, device nodes, lseek ESPIPE
tc01a_fn() {
    insmod "${KO_PATH}" || return 1
    [ -c /dev/sbpipe0 ] && [ -c /dev/sbpipe1 ] || return 1
    [ "$(cat /sys/module/sbpipe/parameters/capacity)" = "4096" ] || return 1
    timeout 15 "${TEST_BIN}" lseek_cap /dev/sbpipe0 4096 || return 1
    rmmod sbpipe
}
run_case "TC01a" "Device nodes, default capacity=4096, lseek=-ESPIPE" tc01a_fn

# TC01b: capacity=128 & TC01c: tu choi capacity=32
tc01b_fn() {
    cleanup_mod
    insmod "${KO_PATH}" capacity=128 || return 1
    [ "$(cat /sys/module/sbpipe/parameters/capacity)" = "128" ] || { rmmod sbpipe; return 1; }
    timeout 15 "${TEST_BIN}" lseek_cap /dev/sbpipe0 128 || { rmmod sbpipe; return 1; }
    rmmod sbpipe || return 1
    if insmod "${KO_PATH}" capacity=32 >/dev/null 2>&1; then
        echo "ERROR: capacity=32 khong bi tu choi!"
        rmmod sbpipe >/dev/null 2>&1 || true
        return 1
    fi
    echo "capacity=32 rejected OK"
}
run_case "TC01b" "Module param capacity=128 & reject capacity=32" tc01b_fn

# Nap lai cau hinh mac dinh de chay TC02..TC12
cleanup_mod
if ! insmod "${KO_PATH}"; then
    echo "[FATAL] Khong the insmod ${KO_PATH}"
    exit 1
fi

run_case "TC02" "Isolation between /dev/sbpipe0 and /dev/sbpipe1" \
    timeout 15 "${TEST_BIN}" isolation /dev/sbpipe0 /dev/sbpipe1 4096

run_case "TC03" "read() FIFO order, wrap-around, odd sizes" \
    timeout 15 "${TEST_BIN}" read_fifo /dev/sbpipe0

run_case "TC04" "read() blocks when empty with writer open, wakes on write" \
    timeout 15 "${TEST_BIN}" read_block /dev/sbpipe0

run_case "TC05" "read() returns 0 (EOF) when no writers open" \
    timeout 15 "${TEST_BIN}" read_eof /dev/sbpipe0

run_case "TC06" "write() partial write when free space < len (>64)" \
    timeout 15 "${TEST_BIN}" write_partial /dev/sbpipe0 4096

run_case "TC07" "write() blocks when full, wakes on read" \
    timeout 15 "${TEST_BIN}" write_block /dev/sbpipe0 4096

run_case "TC08" "write() <=64 atomic boundary & 4-writer no-interleave" \
    timeout 30 "${TEST_BIN}" write_atomic64 /dev/sbpipe0 4096

run_case "TC09" "O_NONBLOCK returns -EAGAIN (and 0 on EOF)" \
    timeout 15 "${TEST_BIN}" nonblock /dev/sbpipe0 4096

run_case "TC10" "signal during blocking read/write (-ERESTARTSYS)" \
    timeout 20 "${TEST_BIN}" signal /dev/sbpipe0 4096

run_case "TC11" "invalid user pointers return -EFAULT, buffer unchanged" \
    timeout 15 "${TEST_BIN}" efault /dev/sbpipe0

run_case "TC12" "poll() readable, writable, full, wake, POLLHUP" \
    timeout 15 "${TEST_BIN}" poll /dev/sbpipe0 4096

# TC13: rmmod khi con file mo phai bi tu choi, dong xong go sach
tc13_fn() {
    local ready stop pid i ok=0
    ready="$(mktemp -u /tmp/sbpipe_ready.XXXXXX)"
    stop="$(mktemp -u /tmp/sbpipe_stop.XXXXXX)"
    rm -f "${ready}" "${stop}"

    "${TEST_BIN}" hold_open /dev/sbpipe0 "${ready}" "${stop}" &
    pid=$!

    for i in $(seq 1 40); do
        if [ -f "${ready}" ]; then ok=1; break; fi
        sleep 0.05
    done
    if [ "${ok}" -ne 1 ]; then
        touch "${stop}"; wait "${pid}" 2>/dev/null || true
        rm -f "${ready}" "${stop}"
        echo "hold_open did not become ready"
        return 1
    fi

    if rmmod sbpipe >/dev/null 2>&1; then
        echo "ERROR: rmmod succeeded while device was still open!"
        rm -f "${ready}" "${stop}"
        kill "${pid}" 2>/dev/null || true; wait "${pid}" 2>/dev/null || true
        return 1
    fi
    if ! grep -q '^sbpipe ' /proc/modules; then
        echo "ERROR: module missing from /proc/modules!"
        touch "${stop}"; wait "${pid}" 2>/dev/null || true
        rm -f "${ready}" "${stop}"
        return 1
    fi
    echo "rmmod refused while open OK"

    touch "${stop}"
    wait "${pid}" || true
    rm -f "${ready}" "${stop}"

    rmmod sbpipe || return 1
    if grep -q '^sbpipe ' /proc/modules; then return 1; fi
    if [ -e /dev/sbpipe0 ] || [ -e /dev/sbpipe1 ]; then return 1; fi
    echo "rmmod after close cleaned /dev/sbpipe* OK"
}
run_case "TC13" "rmmod refused while open, clean unload after close" tc13_fn

# TC14: stress test 4W/4R >= 60s
tc14_fn() {
    cleanup_mod
    insmod "${KO_PATH}" || return 1
    timeout "$((STRESS_SECS + 30))" "${TEST_BIN}" stress /dev/sbpipe0 4 4 "${STRESS_SECS}"
    local rc=$?
    rmmod sbpipe >/dev/null 2>&1 || true
    return "${rc}"
}
run_case "TC14" "Stress test 4W/4R for ${STRESS_SECS}s (self-verifying)" tc14_fn

# TC15: kiem tra dmesg moi phat sinh
dmesg > "${DMESG_AFTER}"
BASE_LINES="$(wc -l < "${DMESG_BEFORE}")"
CUR_LINES="$(wc -l < "${DMESG_AFTER}")"
if [ "${CUR_LINES}" -ge "${BASE_LINES}" ]; then
    tail -n "+$((BASE_LINES + 1))" "${DMESG_AFTER}" > "${DMESG_NEW}"
else
    cp "${DMESG_AFTER}" "${DMESG_NEW}"
fi

tc15_fn() {
    local hits
    hits="$(grep -iE '(Oops|BUG:|kernel BUG|WARNING:|Call Trace:|sleeping function called|Kernel panic|soft lockup|hard lockup|general protection fault|RCU stall|lockdep|possible .* locking|inconsistent lock state|KASAN|UBSAN)' "${DMESG_NEW}" || true)"
    if [ -n "${hits}" ]; then
        echo "Phat hien canh bao/loi trong dmesg:"
        echo "${hits}"
        return 1
    fi
    echo "dmesg clean (new lines: $(wc -l < "${DMESG_NEW}"))"
}
run_case "TC15" "dmesg free of Oops/BUG/WARNING/debug alerts" tc15_fn

echo
echo "=== NEW DMESG LINES ==="
cat "${DMESG_NEW}"
echo "======================="
echo "SUMMARY: TOTAL=$((PASS_CNT + FAIL_CNT)) PASS=${PASS_CNT} FAIL=${FAIL_CNT}"
echo "Log saved  : ${RUN_LOG}"
echo "Full dmesg : ${DMESG_AFTER}"

[ "${FAIL_CNT}" -eq 0 ]
