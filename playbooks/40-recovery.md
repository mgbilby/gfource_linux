# Playbook 40 — T2 to M4 DFU Recovery

> **Hardware scope:** The M4 Mac Mini is the only hardware tested for this
> repository. Procedures for other Apple Silicon models are unverified and
> must be validated independently before use.

Recovery of macOS when it is no longer installed or bootable on the tested M4
Mac Mini. This procedure was validated end to end; deduce the target's model
identifier on the Mac with `sysctl -n hw.model`. It restores a factory macOS
from a connected Mac running Linux. **No Apple Configurator, no second Mac
running macOS.**

Verified chain: Port DFU → iBSS → iBEC → ramdisk → SEP → kernelcache →
restore mode → full erase restore of current macOS → Setup Assistant.

## Working configuration

- Host: any Linux distribution with standard xHCI USB support, plain USB-C
  cable (**not** a Thunderbolt-marked cable), direct connection, no hub
- Target: Mac mini M4, cable in the **middle USB-C port** on the back panel
- Toolchain: libimobiledevice stack built from source at specific commits (below)
- Dedicated `usbmuxd` instance with `-p` and a `UNIX:`-prefixed socket
- IPSW: a macOS **Restore** IPSW (26.x validated; see "IPSW notes")

## Key findings (each one cost a failed attempt)

- idevicerestore **git HEAD fails** on the validated M4 Mac Mini target: the device accepts the Ace3
  payload, disconnects, and never re-enumerates
  ("Device did not reconnect in DFU mode. Port DFU failed."). Docker images
  built from HEAD fail identically — the container is not the cause; HEAD
  libirecovery/idevicerestore is. **Pin the commits.**
- `USBMUXD_SOCKET_ADDRESS` requires the `UNIX:` prefix; a bare path is parsed
  as a TCP address and silently falls back to the default socket.
- Sequoia 15.6.1 (24G90) also failed at the Port DFU stage; 26.x succeeded.
- A SIGABRT mid-restore traced to a non-system `sudo` wrapper; run the restore
  from a root shell.

## Steps

### 1. Install build dependencies

```bash
sudo apt-get update && sudo apt-get install -y \
  build-essential git autoconf automake libtool pkg-config \
  libreadline-dev libcurl4-openssl-dev libssl-dev libzip-dev \
  zlib1g-dev libusb-1.0-0-dev python3-dev udev usbmuxd
```

### 2. Layout

Everything lives under one root, `~/m4dfu`:

```
~/m4dfu/
  src/       component checkouts (build trees)
  prefix/    installed toolchain (bin/, lib/, include/)
  ipsw/      firmware images
  cache/     idevicerestore cache
  logs/      build and restore logs
  scripts/   build/run scripts
```

### 3. Download the IPSW

Fetch the current signed Restore IPSW for the target model from the
ipsw.me device API (`https://api.ipsw.me/v4/device/$MODEL`, where `MODEL`
is the target's model identifier from `sysctl -n hw.model` on the Mac) and
place it in `~/m4dfu/ipsw/`. Then set `IPSW` to the downloaded file:
`IPSW=$HOME/m4dfu/ipsw/UniversalMac_<version>_<build>_Restore.ipsw`.

### 4. Build the pinned stack

```bash
mkdir -p ~/m4dfu/{src,prefix,ipsw,cache,logs,scripts}
cat > ~/m4dfu/scripts/build.sh <<'EOF'
#!/bin/bash
set -euo pipefail

BASE=$HOME/m4dfu
PREFIX=$BASE/prefix
SRC=$BASE/src
LOG=$BASE/logs/build.log

export PKG_CONFIG_PATH="$PREFIX/lib/pkgconfig"
export LD_LIBRARY_PATH="$PREFIX/lib"

mkdir -p "$SRC" "$PREFIX"
cd "$SRC"

pin() {  # pin <repo> [commit]
  local r=$1 c=${2:-}
  echo "===== $r @ ${c:-HEAD} =====" | tee -a "$LOG"
  rm -rf "$r"
  git clone --depth 1 "https://github.com/libimobiledevice/$r.git"
  cd "$r"
  if [ -n "$c" ]; then
    git fetch --depth 1 origin "$c"
    git checkout "$c"
  fi
  ./autogen.sh --prefix="$PREFIX" >> "$LOG" 2>&1
  make -j"$(nproc)" >> "$LOG" 2>&1
  make install >> "$LOG" 2>&1
  cd "$SRC"
  echo "===== $r @ ${c:-HEAD}: OK =====" | tee -a "$LOG"
}

pin libplist                    # HEAD
pin libimobiledevice-glue       # HEAD
pin libusbmuxd  93eb168
pin libtatsu    e7d6ad1
pin libimobiledevice            # HEAD
pin usbmuxd     3ded00c
pin libirecovery 93c117c
pin idevicerestore 60192e9

echo "===== build complete ====="
"$PREFIX/bin/idevicerestore" --version 2>&1 | head -1
EOF
chmod +x ~/m4dfu/scripts/build.sh
~/m4dfu/scripts/build.sh
```

The version line must read exactly:

```
idevicerestore 1.0.0-276-g60192e9 (libirecovery 1.3.1-12-g93c117c, libtatsu 1.0.5-6-ge7d6ad1)
```

### 5. Mask the distro usbmuxd

```bash
sudo systemctl mask usbmuxd 2>/dev/null; sudo pkill -x usbmuxd || true
```

### 6. Start the dedicated usbmuxd (own terminal, keep running)

```bash
sudo env LD_LIBRARY_PATH=$HOME/m4dfu/prefix/lib \
  ~/m4dfu/src/usbmuxd/src/usbmuxd \
  -f -p \
  -C /tmp/dfu-usbmuxd-config \
  -S /tmp/dfu-usbmuxd.sock \
  -P /tmp/dfu-usbmuxd.pid
```

Wait for `Initialization complete`.

### 7. Put the target Mac in DFU and verify

- Unplug power ~10 s.
- Hold the power button while plugging power back in; keep holding ~10 s.
- Screen stays black.

```bash
lsusb | grep -i 05ac        # expect: 05ac:f014 (Port DFU Mode)
```

### 8. Dry run (optional but recommended)

Performs the whole chain and exits before writing anything:

```bash
sudo env LD_LIBRARY_PATH=$HOME/m4dfu/prefix/lib \
  USBMUXD_SOCKET_ADDRESS=UNIX:/tmp/dfu-usbmuxd.sock \
  $HOME/m4dfu/prefix/bin/idevicerestore \
  -e -z -d \
  --cache-path $HOME/m4dfu/cache \
  "$IPSW"
```

Pass markers, in order: `Port DFU restore successful. Continuing.` →
`Device is now in restore mode. Exiting as requested.`

Find your machine's ECID in the `lsusb -v` SerialNumber string (`ECID:` field,
hex) and pass `--ecid 0x<ECID>` to scope the run to that device; omit it to
target whatever is attached.

### 9. Real restore (root shell, no sudo wrapper)

```bash
sudo -s
H=/home/$(logname)
IPSW=$H/m4dfu/ipsw/UniversalMac_<version>_<build>_Restore.ipsw
export LD_LIBRARY_PATH=$H/m4dfu/prefix/lib
export USBMUXD_SOCKET_ADDRESS=UNIX:/tmp/dfu-usbmuxd.sock
$H/m4dfu/prefix/bin/idevicerestore \
  -e -d --no-input --plain-progress \
  --cache-path $H/m4dfu/cache \
  --variant 'Customer Erase Install (IPSW)' \
  "$IPSW"
```

Pass markers: `Device is now in restore mode` → long OS transfer (progress
lines `Unknown operation (NN)` are normal) → `Status: Restore Finished` →
`DONE` → the Mac reboots into the macOS Setup Assistant with a factory-clean
partition map.

## Pitfalls (all hit in practice)

- **HEAD libirecovery/idevicerestore**: Port DFU reconnect never seen. Pin.
- **Stale-lib shadowing**: switching between HEAD and pinned builds leaves both
  `.so` files installed with the SONAME symlinks pointing at the HEAD file. If
  `--version` shows HEAD versions after pinning:
  ```bash
  cd ~/m4dfu/prefix/lib
  rm -f libirecovery-1.0.so.5.2.0 libtatsu.so.0.1.1
  ln -sfn libirecovery-1.0.so.5.1.2 libirecovery-1.0.so.5
  ln -sfn libirecovery-1.0.so.5   libirecovery-1.0.so
  ln -sfn libtatsu.so.0.0.3       libtatsu.so.0
  ln -sfn libtatsu.so.0           libtatsu.so
  ```
- **Build order**: usbmuxd HEAD requires libimobiledevice ≥ 1.3.0 (preflight
  worker) — build libimobiledevice before usbmuxd, as in the script.
- **Socket address**: `UNIX:` prefix mandatory; bare paths silently fall back
  to `/var/run/usbmuxd`.
- **Cable/port**: plain USB-C data cable, direct, middle USB-C port on the
  Mac mini M4 back panel.
- **IPSW notes**: use 26.x/27.x Restore IPSWs; 15.6.1 (24G90) failed at Port
  DFU on this hardware. Use *Restore* IPSWs (full factory images), not
  installer-app packages.

## Credits

- [libimobiledevice](https://github.com/libimobiledevice) — the whole stack.
- [idevicerestore issue #755](https://github.com/libimobiledevice/idevicerestore/issues/755):
  **anticultist** (confirmed dry run + full restore on M4 Mac mini hardware
  and published the exact working command set and commits), **themodev**
  (dedicated usbmuxd `-p` recipe and the `UNIX:` socket-prefix bug),
  **StormYudi** (IPSW-version and Docker observations), **nikias** (maintainer
  guidance).
- Apple: [revive/restore firmware guidance](https://support.apple.com/en-us/108900)
  (cable and DFU-entry reference).
- [ipsw.me](https://ipsw.me) — signed Restore-IPSW URL discovery.
