#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# gravity-locker-rehearsal.sh — GL-7 loopback/VM dress rehearsal harness
#
# Usage:
#   ./gravity-locker-rehearsal.sh loopback   # loopback negative/resume tests
#   ./gravity-locker-rehearsal.sh vm         # same-arch VM dress rehearsal
#   ./gravity-locker-rehearsal.sh all        # both
#
# Requirements: cryptsetup >= 2.6, dracut, lsinitrd, btrfs-progs, python3, rsync
# Run as root on an aarch64 Linux system (bare metal or VM).
#
# Review fixes applied:
# 1. Loopback tests invoke named unit tests individually and assert exit
#    status — no more SKIP references that guarantee failure.
# 2. Tripwire script uses sha256sum exit status directly (was inverted).
# 3. VM verify gate accepts ROOT/BOOT/ESP env vars and passes them through.
# 4. No set -e; PYTHONDONTWRITEBYTECODE=1 prevents __pycache__ in repo.

# Do NOT use set -e — we collect failures and report a complete summary.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(dirname "$SCRIPT_DIR")"
TOOL="$SCRIPT_DIR/gravity-locker.py"
PYTHON="python3"
export PYTHONDONTWRITEBYTECODE=1

PASS=0
FAIL=0
WARN=0
SKIP=0

red='\033[0;31m'
green='\033[0;32m'
yellow='\033[0;33m'
blue='\033[0;34m'
nc='\033[0m'

pass()  { echo -e "${green}PASS${nc}  $1"; PASS=$((PASS+1)); }
fail()  { echo -e "${red}FAIL${nc}  $1"; FAIL=$((FAIL+1)); }
warn()  { echo -e "${yellow}WARN${nc}  $1"; WARN=$((WARN+1)); }
skip()  { echo -e "${blue}SKIP${nc}  $1"; SKIP=$((SKIP+1)); }
info()  { echo -e "${blue}INFO${nc}  $1"; }

section() {
    echo
    echo "=== $1 ==="
    echo
}

check_command() {
    if command -v "$1" &>/dev/null; then
        pass "command '$1' available"
    else
        fail "command '$1' not found"
    fi
}

# Run a single named unit test and assert it passes.
# Usage: run_unit_test "TestClass.test_method" "description"
run_unit_test() {
    local test_name="$1"
    local desc="$2"
    local pycache_prefix
    pycache_prefix=$(mktemp -d)
    local output
    output=$(cd "$REPO_ROOT" && PYTHONPYCACHEPREFIX="$pycache_prefix" PYTHONPATH=src:. \
        $PYTHON -m unittest "tests.test_gravity_locker.${test_name}" 2>&1)
    local rc=$?
    rm -rf "$pycache_prefix"
    if [ "$rc" -eq 0 ] && echo "$output" | grep -q "^OK"; then
        pass "$desc"
    else
        fail "$desc (exit=$rc): $(echo "$output" | tail -3)"
    fi
}

# ── Preflight ──────────────────────────────────────────────────────

preflight() {
    section "Preflight"

    check_command cryptsetup
    check_command dracut
    check_command lsinitrd
    check_command btrfs
    check_command python3
    check_command rsync
    check_command losetup
    check_command wipefs

    local ver
    ver=$(cryptsetup --version 2>/dev/null | awk '{print $2}' || echo "0.0")
    local major minor
    major=$(echo "$ver" | cut -d. -f1)
    minor=$(echo "$ver" | cut -d. -f2)
    if [ "$major" -gt 2 ] || { [ "$major" -eq 2 ] && [ "$minor" -ge 6 ]; }; then
        pass "cryptsetup $ver >= 2.6"
    else
        fail "cryptsetup $ver < 2.6 (journaled reencrypt requires >= 2.6)"
    fi

    local arch
    arch=$(uname -m)
    if [ "$arch" = "aarch64" ] || [ "$arch" = "arm64" ]; then
        pass "architecture $arch (same-arch rehearsal)"
    else
        warn "architecture $arch — same-arch (aarch64) recommended for VM rehearsal"
    fi

    if [ "$(id -u)" -eq 0 ]; then
        pass "running as root"
    else
        fail "must run as root"
    fi

    if [ -f "$TOOL" ]; then
        pass "gravity-locker.py found at $TOOL"
    else
        fail "gravity-locker.py not found at $TOOL"
    fi

    local pycache_prefix
    pycache_prefix=$(mktemp -d)
    if PYTHONPYCACHEPREFIX="$pycache_prefix" $PYTHON -m py_compile "$TOOL" 2>/dev/null; then
        pass "gravity-locker.py compiles"
    else
        fail "gravity-locker.py has syntax errors"
    fi
    rm -rf "$pycache_prefix"
}

# ── Loopback behavioral tests ──────────────────────────────────────

loopback() {
    section "Loopback behavioral tests"

    local workdir
    workdir=$(mktemp -d)
    trap "rm -rf $workdir" EXIT

    info "Working directory: $workdir"

    # Test 1: Full unit test suite — capture skip count for review
    section "Test 1: Full unit test suite"
    local pycache_prefix
    pycache_prefix=$(mktemp -d)
    local suite_output
    suite_output=$(cd "$REPO_ROOT" && PYTHONPYCACHEPREFIX="$pycache_prefix" PYTHONPATH=src:. \
        $PYTHON -m unittest discover -s tests 2>&1)
    local suite_rc=$?
    rm -rf "$pycache_prefix"
    echo "$suite_output" | tail -5
    if [ "$suite_rc" -eq 0 ] && echo "$suite_output" | grep -q "^OK"; then
        pass "full unit test suite passes"
    else
        fail "full unit test suite failed (exit=$suite_rc)"
    fi
    # Report skipped tests for explicit review
    local skip_count
    skip_count=$(echo "$suite_output" | grep -oP 'skipped=\K\d+' || echo "0")
    if [ "$skip_count" -gt 0 ]; then
        warn "unit suite has $skip_count skipped tests — review required"
        echo "$suite_output" | grep -i "skipped" || true
    fi

    # Test 2: CLI help renders with exit 0
    section "Test 2: CLI help exit status"
    if $PYTHON "$TOOL" --help &>/dev/null; then
        pass "--help exits 0"
    else
        fail "--help exits nonzero"
    fi

    if $PYTHON "$TOOL" verify-boot --help &>/dev/null; then
        pass "verify-boot --help exits 0"
    else
        fail "verify-boot --help exits nonzero"
    fi

    # Test 3: verify-boot fails closed on missing state — assert exit status
    section "Test 3: verify-boot fail-closed on missing state (exit status)"
    $PYTHON "$TOOL" verify-boot --state-dir "$workdir/nonexistent" &>/dev/null
    local rc=$?
    if [ "$rc" -ne 0 ]; then
        pass "verify-boot exits nonzero ($rc) on missing state"
    else
        fail "verify-boot exited 0 on missing state — should fail closed"
    fi

    # Test 4: verify-boot fails on tampered HMAC — assert exit status
    section "Test 4: HMAC tampering detection (exit status)"
    local state_dir="$workdir/state-hmac"
    mkdir -p "$state_dir"
    echo '{"stage":0,"completed":[],"_hmac":"invalid"}' > "$state_dir/gravity-locker-state.json"
    $PYTHON "$TOOL" verify-boot --state-dir "$state_dir" &>/dev/null
    rc=$?
    if [ "$rc" -ne 0 ]; then
        pass "verify-boot exits nonzero ($rc) on tampered HMAC"
    else
        fail "verify-boot exited 0 on tampered HMAC — should fail closed"
    fi

    # Tests 5-10: Invoke named unit tests individually
    # Each test is executed and its exit status asserted — no SKIP references.

    section "Test 5: Missing crypttab fails verify-boot (behavioral)"
    run_unit_test "GLSecurityFindingTests.test_verify_boot_missing_crypttab_fails" \
        "missing crypttab fails verify-boot"

    section "Test 6: Boot ID deduplication (behavioral)"
    run_unit_test "GLSecurityFindingTests.test_verify_boot_deduplicates_same_boot_id" \
        "same boot ID not counted twice"
    run_unit_test "GLSecurityFindingTests.test_verify_boot_clears_marker_after_distinct_boots" \
        "IN-USE cleared only after N distinct boots"

    section "Test 7: Swap plain dm-crypt (behavioral)"
    run_unit_test "GLSecurityFindingTests.test_swap_uses_plain_dmcrypt" \
        "swap uses plainOpen (not luksFormat)"
    run_unit_test "GLSecurityFindingTests.test_swap_crypttab_uses_plain" \
        "swap crypttab uses plain,swap,cipher,size=512"

    section "Test 8: IN-USE marker lifecycle (behavioral)"
    run_unit_test "GLSecurityFindingTests.test_stage_reboot_does_not_clear_marker" \
        "stage_reboot does not clear IN-USE marker"

    section "Test 9: Firmware partition protection (behavioral)"
    run_unit_test "GLSecurityFindingTests.test_firmware_check_detects_apfs_is" \
        "firmware check detects Apple_APFS_ISC"
    run_unit_test "GLSecurityFindingTests.test_firmware_check_allows_normal_linux" \
        "firmware check allows normal Linux partitions"

    section "Test 10: Tripwire script behavior (behavioral)"
    run_unit_test "GLSecurityFindingTests.test_tripwire_mode_warn_default" \
        "tripwire mode defaults to warn"
    run_unit_test "GLSecurityFindingTests.test_tripwire_mode_block_exit_code" \
        "tripwire block mode sets exit 1"
    run_unit_test "GLSecurityFindingTests.test_tripwire_mode_warn_exit_code" \
        "tripwire warn mode sets exit 0"

    # Test 11: gravity-installer-luks.py verify argument validation
    section "Test 11: gravity-installer-luks.py verify argument validation"
    if $PYTHON "$REPO_ROOT/tools/gravity-installer-luks.py" verify --help &>/dev/null; then
        pass "gravity-installer-luks.py verify --help exits 0"
    else
        fail "gravity-installer-luks.py verify --help exits nonzero"
    fi
    if $PYTHON "$REPO_ROOT/tools/gravity-installer-luks.py" verify --strict &>/dev/null 2>&1; then
        fail "gravity-installer-luks.py verify accepted --strict — should reject it"
    else
        pass "gravity-installer-luks.py verify rejects --strict (correct)"
    fi
}

# ── VM rehearsal ───────────────────────────────────────────────────

vm_rehearsal() {
    section "Same-arch VM dress rehearsal"

    info "VM rehearsal requires a pre-built encrypted image and a bootable VM."
    info "This section validates the tool against a live encrypted system."
    echo

    local root_source
    root_source=$(findmnt -n -o SOURCE --target / 2>/dev/null || echo "")

    if [[ "$root_source" == /dev/mapper/* ]]; then
        pass "root is on LUKS mapper: $root_source"

        local mapper
        mapper=$(basename "$root_source")

        if cryptsetup status "$mapper" &>/dev/null; then
            pass "mapper $mapper is active"
        else
            fail "mapper $mapper is not active"
        fi

        if [ -f /etc/crypttab ] && grep -q "$mapper" /etc/crypttab; then
            pass "crypttab entry for $mapper present"
        else
            fail "crypttab entry for $mapper not found — boot config incomplete"
        fi

        if [ -n "${STATE_DIR:-}" ]; then
            info "Running verify-boot with STATE_DIR=$STATE_DIR"
            if $PYTHON "$TOOL" verify-boot --state-dir "$STATE_DIR" --boot-proofs "${BOOT_PROOFS:-3}"; then
                pass "verify-boot completed"
            else
                fail "verify-boot failed"
            fi
        else
            fail "STATE_DIR not set — verify-boot cannot run (required for VM gate)"
        fi

        # Check swap encryption — plain dm-crypt
        if swapon --show --noheadings 2>/dev/null | grep -q "/dev/mapper/"; then
            pass "encrypted swap active"
            if grep -q "plain" /etc/crypttab 2>/dev/null; then
                pass "swap uses plain dm-crypt (ephemeral, random key per boot)"
            else
                fail "swap crypttab does not use plain dm-crypt"
            fi
        else
            warn "no encrypted swap detected — review whether swap exists on this system"
        fi

        # Run the verify gate with explicit ROOT/BOOT/ESP
        # V6-ESP is only recorded when --esp is supplied. Require it for the full gate.
        if [ -n "${MANIFEST:-}" ]; then
            info "Running verify gate with MANIFEST=$MANIFEST"

            # Build verify args with explicit paths
            local verify_args=(verify --manifest "$MANIFEST" --live)
            if [ -n "${ROOT:-}" ]; then
                verify_args+=(--root "$ROOT")
            else
                verify_args+=(--root /)
            fi
            if [ -n "${BOOT:-}" ]; then
                verify_args+=(--boot "$BOOT")
            else
                verify_args+=(--boot /boot)
            fi
            if [ -n "${ESP:-}" ]; then
                verify_args+=(--esp "$ESP")
            else
                fail "ESP not set — V6-ESP check would be silently omitted. Set ESP=/path/to/esp for the full VM gate."
            fi

            info "Verify args: ${verify_args[*]}"
            local verify_output
            verify_output=$($PYTHON "$REPO_ROOT/tools/gravity-installer-luks.py" "${verify_args[@]}" 2>&1)
            local verify_rc=$?
            echo "$verify_output"
            if [ "$verify_rc" -ne 0 ]; then
                fail "verify gate exited nonzero ($verify_rc)"
            elif echo "$verify_output" | grep -qE "FAIL|WARN|SKIP"; then
                fail "verify gate output contains FAIL/WARN/SKIP — all must be resolved"
            else
                pass "verify gate passed with no FAIL/WARN/SKIP"
            fi
        else
            fail "MANIFEST not set — verify gate cannot run (required for VM rehearsal)"
        fi

    else
        fail "root is not on a LUKS mapper (source: $root_source) — VM rehearsal must run inside the encrypted system"
    fi
}

# ── Summary ────────────────────────────────────────────────────────

summary() {
    section "Summary"
    echo "  PASS: $PASS"
    echo "  FAIL: $FAIL"
    echo "  WARN: $WARN"
    echo "  SKIP: $SKIP"
    echo

    if [ "$FAIL" -gt 0 ] || [ "$WARN" -gt 0 ] || [ "$SKIP" -gt 0 ]; then
        echo -e "${red}Rehearsal has unresolved items (FAIL=$FAIL WARN=$WARN SKIP=$SKIP).${nc}"
        echo -e "${red}Treat every FAIL, WARN, and SKIP as unresolved.${nc}"
        exit 1
    else
        echo -e "${green}Rehearsal PASSED — all checks green, zero unresolved items.${nc}"
        exit 0
    fi
}

# ── Main ───────────────────────────────────────────────────────────

main() {
    local mode="${1:-all}"

    echo "GravityLocker GL-7 Rehearsal Harness"
    echo "====================================="
    echo "Mode: $mode"
    echo "Tool: $TOOL"
    echo

    preflight

    case "$mode" in
        loopback)
            loopback
            ;;
        vm)
            vm_rehearsal
            ;;
        all)
            loopback
            vm_rehearsal
            ;;
        *)
            echo "Usage: $0 {loopback|vm|all}"
            exit 2
            ;;
    esac

    summary
}

main "$@"
