#!/bin/bash
# SPDX-License-Identifier: MIT
set -euo pipefail
arch=$(uname -m)
case "$arch" in
  aarch64|arm64) ;;
  *) echo "FAIL: need an aarch64 guest, got $arch (dracut must execute target binaries)"; exit 1;;
esac
for c in cryptsetup python3 losetup dd chroot findmnt lsblk blockdev wipefs sha256sum mount umount rsync btrfs mkfs.btrfs dracut depmod shred; do
  command -v "$c" >/dev/null 2>&1 || { echo "FAIL: missing command in guest: $c"; exit 1; }
done
TOOL_DIR=${TOOL_DIR:-$HOME/luks-in/tool}
SOURCE_IMG=${SOURCE_IMG:?set SOURCE_IMG}
OUT_DIR=${OUT_DIR:-$HOME/out}
MAPPER=${MAPPER:-gravity}
BOOT_IMG=${BOOT_IMG:-}
CREATE_KERNEL_CMDLINE=${CREATE_KERNEL_CMDLINE:-no}
CREATED_KEY=0
KEY_FILE=${KEY_FILE:-}
cleanup() {
  if [ "$CREATED_KEY" = "1" ] && [ -n "$KEY_FILE" ] && [ -f "$KEY_FILE" ]; then
    shred -u "$KEY_FILE" 2>/dev/null || rm -f "$KEY_FILE"
    echo "ephemeral key file shredded: $KEY_FILE"
  fi
}
trap cleanup EXIT
if [ -n "$BOOT_IMG" ] && [ ! -f "$BOOT_IMG" ]; then
  echo "FAIL: BOOT_IMG set but not found: $BOOT_IMG"; exit 1
fi
mkdir -p "$OUT_DIR"
OUT="$OUT_DIR/rootfs-luks.img"
MANIFEST="$OUT_DIR/rootfs-luks.json"
BOOT_OUT="$OUT_DIR/boot-luks.img"
for f in \
  "$OUT" "$MANIFEST" "$BOOT_OUT" \
  "$OUT_DIR/rootfs-luks.img.sha256" "$OUT_DIR/rootfs-luks.json.sha256" \
  "$OUT_DIR/boot-luks.img.sha256" \
  "$OUT_DIR/recovery-key.txt" "$OUT_DIR/recovery-README.txt" \
  "$OUT_DIR/luks-header-backup.img"; do
  [ ! -e "$f" ] && [ ! -L "$f" ] || { echo "FAIL: $f already exists; refusing to overwrite"; exit 1; }
done
[ -f "$TOOL_DIR/tools/gravity-installer-luks.py" ] && [ -f "$TOOL_DIR/src/luks.py" ] || {
  echo "FAIL: TOOL_DIR must contain tools/gravity-installer-luks.py and src/luks.py"; exit 1;
}
[ -f "$SOURCE_IMG" ] || { echo "FAIL: SOURCE_IMG not found: $SOURCE_IMG"; exit 1; }
cryptsetup --version
if [ -z "$KEY_FILE" ]; then
  KEY_FILE="$OUT_DIR/.luks.key"
  if [ -e "$KEY_FILE" ] || [ -L "$KEY_FILE" ]; then
    echo "FAIL: ephemeral key path already exists: $KEY_FILE"; exit 1
  fi
  CREATED_KEY=1
  umask 077
  read -rsp "New LUKS passphrase: " p1; echo
  read -rsp "Confirm passphrase: " p2; echo
  [ -n "$p1" ] || { echo "FAIL: empty passphrase"; exit 1; }
  [ "$p1" = "$p2" ] || { echo "FAIL: passphrases differ"; exit 1; }
  printf '%s' "$p1" > "$KEY_FILE"
  unset p1 p2
  echo "passphrase captured to owner-only key file: $KEY_FILE (shredded automatically on exit)"
fi
args=(create-image --source "$SOURCE_IMG" --output "$OUT" --mapper "$MAPPER" --key-file "$KEY_FILE" --manifest "$MANIFEST")
case "$CREATE_KERNEL_CMDLINE" in
  YES) args+=(--create-kernel-cmdline);;
  no) ;;
  *) echo "FAIL: CREATE_KERNEL_CMDLINE must be YES or no"; exit 2;;
esac
if [ -n "$BOOT_IMG" ]; then
  cp "$BOOT_IMG" "$BOOT_OUT"
  args+=(--boot-image "$BOOT_OUT")
fi
PYTHONPATH="$TOOL_DIR/src" python3 "$TOOL_DIR/tools/gravity-installer-luks.py" "${args[@]}"
(cd "$OUT_DIR" && sha256sum rootfs-luks.img > rootfs-luks.img.sha256)
(cd "$OUT_DIR" && sha256sum rootfs-luks.json > rootfs-luks.json.sha256)
if [ -n "$BOOT_IMG" ]; then
  (cd "$OUT_DIR" && sha256sum boot-luks.img > boot-luks.img.sha256)
fi
for f in recovery-key.txt recovery-README.txt luks-header-backup.img; do
  [ -f "$OUT_DIR/$f" ] || { echo "FAIL: expected recovery material missing: $f"; exit 1; }
done
echo "BUILD OK — outputs in $OUT_DIR"
echo "copy back to macOS: rootfs-luks.img, rootfs-luks.json, boot-luks.img (if present),"
echo "  all .sha256 sidecars, recovery-key.txt, recovery-README.txt, and luks-header-backup.img"
echo "record all recovery materials OFF-MACHINE now; recovery-key.txt and header backups are sensitive"
echo "never commit recovery materials or leave them in the repository tree"
echo "guest ssh artifacts (host keys, authorized_keys, sshd) live only in this VM disk — delete the VM after install"
