#!/bin/bash
# SPDX-License-Identifier: MIT
set -uo pipefail
fail=0
SSH_TMP=$(mktemp -d /tmp/m4-preflight-ssh.XXXXXX)
trap 'rm -rf "$SSH_TMP"' EXIT
SSH_OPTS=(-o "UserKnownHostsFile=$SSH_TMP/known_hosts" -o StrictHostKeyChecking=accept-new -o "GlobalKnownHostsFile=/dev/null" -o ConnectTimeout=10)
if [ -n "${VM_PORT:-}" ]; then SSH_OPTS+=(-p "$VM_PORT"); fi
if [ "$(uname -s)" != "Darwin" ]; then echo "FAIL: run on macOS (got $(uname -s))"; exit 1; fi
echo "== host =="; sw_vers
echo "== disks =="; diskutil list
echo "== filevault =="
fv_status=$(fdesetup status 2>&1)
fv_rc=$?
printf '%s\n' "$fv_status"
if [ "$fv_rc" -ne 0 ] || ! printf '%s' "$fv_status" | grep -qi 'FileVault is On'; then
  echo "FAIL: FileVault must be On and its status must be readable"; fail=1
else
  echo "ok: FileVault is On"
fi
echo "== filevault conversion idle =="
conv=$( { fdesetup status -verbose 2>/dev/null || true; diskutil apfs list 2>/dev/null || true; } | grep -i "encryption progress" | head -1 || true)
if [ -z "$conv" ]; then
  echo "ok: no FileVault conversion in progress reported"
else
  echo "found: $conv"
  pct=$(printf '%s' "$conv" | grep -oE '[0-9]+%' | head -1 | tr -d '%')
  case "$pct" in
    ''|*[!0-9]*) echo "FAIL: could not parse conversion progress — verify manually before partitioning"; fail=1;;
    *) if [ "$pct" -lt 100 ]; then echo "FAIL: FileVault conversion at ${pct}% — wait until idle before partitioning"; fail=1; else echo "ok: conversion complete"; fi;;
  esac
fi
echo "== time machine =="
tm_status=$(tmutil status 2>&1)
tm_rc=$?
printf '%s\n' "$tm_status"
if [ "$tm_rc" -ne 0 ]; then
  echo "FAIL: could not read Time Machine status"; fail=1
elif printf '%s' "$tm_status" | grep -q 'Running = 1'; then
  echo "FAIL: Time Machine backup running — wait until idle before partitioning"; fail=1
elif ! printf '%s' "$tm_status" | grep -q 'Running = 0'; then
  echo "FAIL: unrecognized Time Machine status — verify manually before partitioning"; fail=1
else
  echo "ok: Time Machine not running"
fi
echo "== apfs =="; diskutil apfs list 2>/dev/null | head -60
for c in diskutil fdesetup tmutil dd ssh scp shasum sed; do
  command -v "$c" >/dev/null 2>&1 || { echo "FAIL: missing command: $c"; fail=1; }
done
if [ -n "${SOURCE_IMG:-}" ] && [ -f "$SOURCE_IMG" ]; then echo "ok: SOURCE_IMG=$SOURCE_IMG"; else echo "FAIL: SOURCE_IMG not set or not found"; fail=1; fi
if [ -n "${BOOT_IMG:-}" ]; then
  if [ -f "$BOOT_IMG" ]; then echo "ok: BOOT_IMG=$BOOT_IMG"; else echo "FAIL: BOOT_IMG set but not found"; fail=1; fi
else
  echo "warn: BOOT_IMG not set (optional if root image contains /boot)"
fi
if [ -n "${TOOL_DIR:-}" ] && [ -f "$TOOL_DIR/tools/gravity-installer-luks.py" ] && [ -f "$TOOL_DIR/src/luks.py" ]; then echo "ok: TOOL_DIR=$TOOL_DIR"; else echo "FAIL: TOOL_DIR must contain tools/gravity-installer-luks.py and src/luks.py"; fail=1; fi
if [ -n "${VM_SSH:-}" ]; then
  echo "testing VM login at $VM_SSH (enter the VM user password when prompted; nothing is stored)"
  guest_arch=$(ssh "${SSH_OPTS[@]}" "$VM_SSH" 'uname -m' 2>/dev/null)
  ssh_rc=$?
  if [ "$ssh_rc" -ne 0 ]; then
    echo "FAIL: VM not reachable at $VM_SSH (boot it, check sshd, check VM_SSH/VM_PORT)"; fail=1
  else
    echo "guest architecture: $guest_arch"
    case "$guest_arch" in
      aarch64|arm64) echo "ok: VM architecture is aarch64";;
      *) echo "FAIL: VM architecture must be aarch64, got $guest_arch"; fail=1;;
    esac
  fi
else
  echo "warn: VM_SSH not set; VM phase will be skipped (run build-in-vm.sh manually in the VM window instead)"
fi
echo
if [ "$fail" -eq 0 ]; then echo "PREFLIGHT OK — read-only, no changes made"; else echo "PREFLIGHT FAILED — read-only, no changes made"; fi
exit "$fail"
