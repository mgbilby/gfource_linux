#!/bin/bash
# SPDX-License-Identifier: MIT
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
PHASE=${1:-all}
OUT_DIR=${OUT_DIR:-$HOME/gfource-out}
REPO_ROOT=$(cd "$HERE/../.." && pwd -P)
SSH_TMP=$(mktemp -d /tmp/m4-install-ssh.XXXXXX)
trap 'rm -rf "$SSH_TMP"' EXIT
VM_PORT=${VM_PORT:-}
SSH_OPTS=(-o "UserKnownHostsFile=$SSH_TMP/known_hosts" -o StrictHostKeyChecking=accept-new -o "GlobalKnownHostsFile=/dev/null" -o ConnectTimeout=10)
SCP_OPTS=(-o "UserKnownHostsFile=$SSH_TMP/known_hosts" -o StrictHostKeyChecking=accept-new -o "GlobalKnownHostsFile=/dev/null" -o ConnectTimeout=10)
if [ -n "$VM_PORT" ]; then SSH_OPTS+=(-p "$VM_PORT"); SCP_OPTS+=(-P "$VM_PORT"); fi

usage() {
  echo "usage: $0 [preflight|partition|vm|write|emit1tr|teardown|all]"
  echo "env: SOURCE_IMG BOOT_IMG TOOL_DIR VM_SSH VM_PORT OUT_DIR RESIZE_ID RESIZE_SIZE ROOT_DISK_ID BOOT_DISK_ID VGID BOOT_BIN_1TR SYSTEM_VOL_1TR PRE_STAGED_DIR READBACK CREATE_KERNEL_CMDLINE"
  echo "gates: EXECUTE_PARTITION=YES EXECUTE_WRITE=YES (print-only by default)"
  echo "OUT_DIR must be outside the repository; default: $HOME/gfource-out"
  echo "CREATE_KERNEL_CMDLINE=YES only when kernel-install requires /etc/kernel/cmdline"
  echo "ssh: password auth by default; known_hosts in a temp dir removed on exit; nothing written to ~/.ssh"
}

sshx() { ssh "${SSH_OPTS[@]}" "$@"; }
scpx() { scp "${SCP_OPTS[@]}" "$@"; }

prepare_out_dir() {
  case "$OUT_DIR" in
    ""|..|../*|*/..|*/../*) echo "FAIL: OUT_DIR must not contain parent traversal"; exit 1;;
  esac
  if [[ "$OUT_DIR" != /* ]]; then OUT_DIR="$PWD/$OUT_DIR"; fi
  case "$OUT_DIR" in
    "$REPO_ROOT"|"$REPO_ROOT"/*) echo "FAIL: OUT_DIR must be outside the repository tree: $REPO_ROOT"; exit 1;;
  esac
  mkdir -p "$OUT_DIR"
  OUT_DIR=$(cd "$OUT_DIR" && pwd -P)
  case "$OUT_DIR" in
    "$REPO_ROOT"|"$REPO_ROOT"/*) echo "FAIL: OUT_DIR resolves inside the repository tree: $REPO_ROOT"; exit 1;;
  esac
}

copy_from_guest() {
  local f
  for f in "$@"; do
    if ! sshx "$VM_SSH" "test -f ~/out/$f"; then
      echo "FAIL: expected guest output is missing: $f"; exit 1
    fi
    scpx "$VM_SSH:~/out/$f" "$OUT_DIR/"
  done
}

verify_readback() {
  local image=$1
  local device=$2
  local sidecar=$3
  local bytes actual expected
  bytes=$(stat -f %z "$image")
  actual=$(sudo dd if="$device" bs=16m 2>/dev/null | head -c "$bytes" | shasum -a 256 | awk '{print $1}' || true)
  expected=$(awk '{print $1}' "$sidecar")
  [ -n "$actual" ] && [ "$actual" = "$expected" ] || {
    echo "FAIL: readback hash mismatch for $device"; exit 1;
  }
  echo "ok: readback hash matches for $device"
}

partition() {
  echo "== partition (full macOS only; never recoveryOS) =="
  diskutil list
  if [ -z "${RESIZE_ID:-}" ] || [ -z "${RESIZE_SIZE:-}" ]; then
    echo "set RESIZE_ID and RESIZE_SIZE from the list above (e.g. RESIZE_ID=disk0sX RESIZE_SIZE=<size>g)"
    echo "remaining layout commands: use the separately reviewed layout procedure"
    return 0
  fi
  echo "will run: diskutil apfs resizeContainer $RESIZE_ID $RESIZE_SIZE"
  if [ "${EXECUTE_PARTITION:-no}" != "YES" ]; then
    echo "print-only; set EXECUTE_PARTITION=YES to execute"
    return 0
  fi
  read -rp "type the identifier ($RESIZE_ID) to confirm: " c
  [ "$c" = "$RESIZE_ID" ] || { echo "aborted: identifier mismatch"; exit 1; }
  sudo diskutil apfs resizeContainer "$RESIZE_ID" "$RESIZE_SIZE"
  diskutil list
}

vm() {
  echo "== vm build =="
  : "${VM_SSH:?set VM_SSH to the disposable guest login}"
  : "${SOURCE_IMG:?set SOURCE_IMG}"
  : "${TOOL_DIR:?set TOOL_DIR (contains tools/gravity-installer-luks.py and src/luks.py)}"
  prepare_out_dir
  [ -f "$TOOL_DIR/tools/gravity-installer-luks.py" ] && [ -f "$TOOL_DIR/src/luks.py" ] || {
    echo "FAIL: TOOL_DIR must contain tools/gravity-installer-luks.py and src/luks.py"; exit 1;
  }
  case "${CREATE_KERNEL_CMDLINE:-no}" in
    YES|no) ;;
    *) echo "FAIL: CREATE_KERNEL_CMDLINE must be YES or no"; exit 2;;
  esac
  sshx "$VM_SSH" "mkdir -p ~/luks-in/tool/src ~/luks-in/tool/tools ~/out"
  scpx "$TOOL_DIR/src/luks.py" "$VM_SSH:~/luks-in/tool/src/luks.py"
  scpx "$TOOL_DIR/tools/gravity-installer-luks.py" "$VM_SSH:~/luks-in/tool/tools/gravity-installer-luks.py"
  scpx "$HERE/build-in-vm.sh" "$VM_SSH:~/luks-in/build-in-vm.sh"
  scpx "$SOURCE_IMG" "$VM_SSH:~/luks-in/rootfs.img"
  remote_command="TOOL_DIR=~/luks-in/tool SOURCE_IMG=~/luks-in/rootfs.img OUT_DIR=~/out CREATE_KERNEL_CMDLINE=${CREATE_KERNEL_CMDLINE:-no}"
  if [ -n "${BOOT_IMG:-}" ]; then
    scpx "$BOOT_IMG" "$VM_SSH:~/luks-in/boot.img"
    remote_command="$remote_command BOOT_IMG=~/luks-in/boot.img"
  fi
  sshx -t "$VM_SSH" "$remote_command bash ~/luks-in/build-in-vm.sh"
  copy_from_guest \
    rootfs-luks.img rootfs-luks.json \
    rootfs-luks.img.sha256 rootfs-luks.json.sha256 \
    recovery-key.txt recovery-README.txt luks-header-backup.img
  if [ -n "${BOOT_IMG:-}" ]; then
    copy_from_guest boot-luks.img boot-luks.img.sha256
  elif sshx "$VM_SSH" "test -f ~/out/boot-luks.img"; then
    echo "FAIL: unexpected boot-luks.img without BOOT_IMG; refusing ambiguous outputs"; exit 1
  fi
  echo "outputs in $OUT_DIR"
  echo "recovery materials copied — record them OFF-MACHINE now"
  echo "recovery-key.txt and header backups are sensitive; never commit them or leave them in the repo tree"
}

write() {
  echo "== raw write (full macOS; triple-check identifiers) =="
  : "${ROOT_DISK_ID:?set ROOT_DISK_ID from diskutil list — match by size+type, never order}"
  prepare_out_dir
  case "${READBACK:-YES}" in
    YES|no) ;;
    *) echo "FAIL: READBACK must be YES or no"; exit 2;;
  esac
  BOOT_PRESENT=0
  if [ -f "$OUT_DIR/boot-luks.img" ]; then
    BOOT_PRESENT=1
    : "${BOOT_DISK_ID:?set BOOT_DISK_ID from diskutil list — match by size+type, never order}"
  else
    if [ -n "${BOOT_DISK_ID:-}" ]; then
      echo "FAIL: BOOT_DISK_ID set but boot-luks.img is missing"; exit 1
    fi
    if [ -e "$OUT_DIR/boot-luks.img.sha256" ] || [ -L "$OUT_DIR/boot-luks.img.sha256" ]; then
      echo "FAIL: boot sidecar exists without boot-luks.img"; exit 1
    fi
    BOOT_DISK_ID=""
    echo "no boot-luks.img in $OUT_DIR — root image contains /boot; no boot target needed"
  fi
  echo "== pre-write integrity check =="
  for f in rootfs-luks.img rootfs-luks.json rootfs-luks.img.sha256 rootfs-luks.json.sha256; do
    [ -f "$OUT_DIR/$f" ] || { echo "FAIL: required output is missing: $f"; exit 1; }
  done
  (cd "$OUT_DIR" && shasum -a 256 -c rootfs-luks.img.sha256) || { echo "FAIL: root image hash mismatch — do not write"; exit 1; }
  (cd "$OUT_DIR" && shasum -a 256 -c rootfs-luks.json.sha256) || { echo "FAIL: manifest hash mismatch — do not write"; exit 1; }
  if [ "$BOOT_PRESENT" = "1" ]; then
    [ -f "$OUT_DIR/boot-luks.img.sha256" ] || { echo "FAIL: boot-luks.img.sha256 missing"; exit 1; }
    (cd "$OUT_DIR" && shasum -a 256 -c boot-luks.img.sha256) || { echo "FAIL: boot image hash mismatch — do not write"; exit 1; }
  fi
  diskutil list
  echo "targets: root=/dev/r$ROOT_DISK_ID${BOOT_DISK_ID:+ boot=/dev/r$BOOT_DISK_ID}"
  if [ "${EXECUTE_WRITE:-no}" != "YES" ]; then
    echo "print-only; set EXECUTE_WRITE=YES only after verifying identifiers above"
    return 0
  fi
  read -rp "type the ROOT identifier ($ROOT_DISK_ID) to confirm: " c
  [ "$c" = "$ROOT_DISK_ID" ] || { echo "aborted: identifier mismatch"; exit 1; }
  if [ "$BOOT_PRESENT" = "1" ]; then
    read -rp "type the BOOT identifier ($BOOT_DISK_ID) to confirm: " c
    [ "$c" = "$BOOT_DISK_ID" ] || { echo "aborted: identifier mismatch"; exit 1; }
  fi
  diskutil umount "/dev/$ROOT_DISK_ID" 2>/dev/null || true
  if [ "$BOOT_PRESENT" = "1" ]; then diskutil umount "/dev/$BOOT_DISK_ID" 2>/dev/null || true; fi
  sudo dd if="$OUT_DIR/rootfs-luks.img" of="/dev/r$ROOT_DISK_ID" bs=16m
  if [ "$BOOT_PRESENT" = "1" ]; then
    sudo dd if="$OUT_DIR/boot-luks.img" of="/dev/r$BOOT_DISK_ID" bs=16m
  fi
  if [ "${READBACK:-YES}" = "YES" ]; then
    echo "== readback verification =="
    verify_readback "$OUT_DIR/rootfs-luks.img" "/dev/r$ROOT_DISK_ID" "$OUT_DIR/rootfs-luks.img.sha256"
    if [ "$BOOT_PRESENT" = "1" ]; then
      verify_readback "$OUT_DIR/boot-luks.img" "/dev/r$BOOT_DISK_ID" "$OUT_DIR/boot-luks.img.sha256"
    fi
  fi
  diskutil list
  echo "write done; Ctrl-T during dd shows progress on BSD dd"
}

emit1tr() {
  echo "== emit 1TR registration script =="
  : "${VGID:?set VGID (from diskutil apfs list or installer output)}"
  : "${BOOT_BIN_1TR:?set BOOT_BIN_1TR = boot object path as visible in 1TR, e.g. /Volumes/STAGE/boot.bin}"
  : "${SYSTEM_VOL_1TR:?set SYSTEM_VOL_1TR = system volume path as visible in 1TR}"
  OUT_DIR=${PRE_STAGED_DIR:-$OUT_DIR}
  prepare_out_dir
  DEST="$OUT_DIR"
  content=$(<"$HERE/register-1tr.sh.template")
  content=${content//@VGID@/$VGID}
  content=${content//@BOOT_BIN@/$BOOT_BIN_1TR}
  content=${content//@SYSTEM_VOL@/$SYSTEM_VOL_1TR}
  printf '%s\n' "$content" > "$DEST/register-1tr.sh"
  chmod +x "$DEST/register-1tr.sh"
  echo "wrote $DEST/register-1tr.sh"
  echo "deliver via USB stick (removable afterwards) or pre-staged internal volume;"
  echo "run in 1TR: bash /Volumes/<name>/register-1tr.sh   (add CLEANUP=YES to self-remove the script copy)"
}

teardown() {
  echo "== teardown =="
  if [ -n "${VM_SSH:-}" ]; then
    sshx "$VM_SSH" 'shred -u ~/out/.luks.key 2>/dev/null && echo guest-key-shredded || echo no-guest-key-file' || echo "warn: guest unreachable; key file (if any) dies with the VM disk"
  fi
  rm -rf "$SSH_TMP"
  trap - EXIT
  echo "temp ssh dir removed: $SSH_TMP"
  echo "nothing was written to ~/.ssh (known_hosts lived in the temp dir; password auth stores no keys)"
  echo "manual remainder: delete the build VM in UTM/VMware — its virtual disk held the guest sshd host keys and any authorized_keys."
  echo "the installed Gravity system never received them: it derives from the CDN source image, not the VM disk."
  echo "if register-1tr.sh was pre-staged on an internal volume, run it with CLEANUP=YES or delete it there."
}

case "$PHASE" in
  preflight) "$HERE/preflight.sh";;
  partition) partition;;
  vm) vm;;
  write) write;;
  emit1tr) emit1tr;;
  teardown) teardown;;
  all)
    "$HERE/preflight.sh"
    partition
    vm
    write
    emit1tr
    echo "== remaining manual steps =="
    echo "1. boot to 1TR (hold power button -> Options -> Terminal)"
    echo "2. run the delivered register-1tr.sh (see emit1tr output for path)"
    echo "3. reboot, hold power button, choose the Gravity stub, enter LUKS passphrase"
    echo "4. run the reviewed verification gate for this standalone VM workflow and resolve every FAIL, WARN, and SKIP"
    echo "5. run: $0 teardown"
    ;;
  *) usage; exit 2;;
esac
