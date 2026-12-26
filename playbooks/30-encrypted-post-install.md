# Playbook 30 — Post-install encryption with GravityLocker

> **Hardware scope:** The M4 Mac Mini is the only hardware tested for this
> repository. Procedures for other Apple Silicon models are unverified and
> must be validated independently before use.

GravityLocker is the AsahiLocker-style post-install, in-place encryption path
for Gravity Linux. It converts an existing plaintext Gravity root through a
RAM-rescue environment without reinstalling. It works with either an existing
dual-boot or single-boot Gravity layout; it does not install Gravity or remove
macOS.

For encryption during installation, use playbooks 10 and 20 instead. The
conversion stages and safety contracts are in `docs/gravity-locker-spec.md`.

> **Real-disk gate closed:** GravityLocker rehearsal is incomplete. Do not
> convert an internal disk until loopback and same-architecture VM rehearsals
> are green, every `WARN`, `SKIP`, and `FAIL` is resolved, the evidence has
> been independently reviewed, and a separate explicit real-disk go/no-go has
> been given.

## Steps

### Step 1 — Identify the existing layout and stage recovery

Confirm that Gravity Linux is already installed, bootable, and plaintext.
Record whether macOS remains installed. Back up the Gravity data and, when
present, complete Time Machine and save the FileVault recovery key off-machine.

Stage `playbooks/40-recovery.md` from a connected Mac running Linux. Preserve
`Apple_APFS_ISC` (`AF0B`), `Apple_APFS_Recovery` (`AF0C`), and the reviewed
APFS stub (`AF0A`).

### Step 2 — Stage the tool and recovery material

- Run the current unit suite and record its actual result; mock-based tests are
  not cryptsetup, loopback, VM, or M4 hardware validation.
- Stage `tools/gravity-locker.py` and `src/luks.py` outside the repository.
- Prepare off-machine passphrase storage and two independent header-backup
  destinations.
- Keep hibernation disabled. The plain dm-crypt swap still requires a real
  dispose-and-reboot test, and no persistent swap keyfile is approved.
- Keep tripwire warn mode. Block mode remains unapproved pending independent
  behavioral review.

### Step 3 — Rehearse on a matching disposable test volume

Run the GravityLocker loopback and same-architecture VM rehearsals against a
disposable test volume matching the existing dual-boot or single-boot layout.
Exercise interruption and resume at every stage, missing and tampered state,
target refusal, recovery-key and header-backup handling, boot-configuration
rewriting, swap disposal and reboot, and final verification.

Resolve every `WARN`, `SKIP`, and `FAIL`, including intentional harness skips,
and obtain independent review of the redacted evidence.

### Step 4 — Obtain the separate real-disk decision

Stop unless the explicit go/no-go names post-install GravityLocker, the
existing layout, and the exact target. Approval for install-time playbook 10
or 20 does not approve this in-place conversion.

### Step 5 — Run online preflight and build RAM rescue

Only after approval, use an absolute state directory outside the repository
that survives the rescue reboot. Run each stage separately:

```bash
STATE_DIR=/boot/gfource-state
sudo python3 tools/gravity-locker.py run \
  --state-dir "$STATE_DIR" --stage preflight \
  --strict --tripwire-mode warn
sudo python3 tools/gravity-locker.py run \
  --state-dir "$STATE_DIR" --stage ram_rescue \
  --strict --tripwire-mode warn
```

Review the preflight evidence and generated rescue entry before rebooting. Do
not omit `--stage`; the CLI default is all stages.

### Step 6 — Perform the staged in-memory conversion

Boot the reviewed RAM-rescue entry and confirm that the running environment is
not the target. Re-list devices and re-verify the target by PARTUUID, size, and
type. Then run only the next approved stage, in this order:

```text
rescue_verify → shrink → reencrypt → verify_header → resize → recovery
→ boot_config → swap → tripwire → gate → reboot
```

Use the same `--state-dir`, `--strict`, and `--tripwire-mode warn` options for
each `run` invocation. Type confirmations only after independently checking
the target. Never delete old initramfs images, reuse an ambiguous mapper, or
continue after an unverified SELinux relabel or header check.

### Step 7 — Verify after each distinct reboot

Complete the gate before rebooting into the converted system. After each
distinct reboot, run:

```bash
sudo python3 tools/gravity-locker.py verify-boot \
  --state-dir "$STATE_DIR" --boot-proofs 3
cat /proc/cmdline
findmnt /
sudo cryptsetup status gravity
```

GravityLocker's gate uses its state file. Review the conversion-gate evidence
and these live checks after every boot. Exit status 0 does **not** clear an
earlier `WARN` or `SKIP`.

For a dual-boot layout, prove both macOS and encrypted Gravity Linux. For a
single-boot layout, prove encrypted Gravity Linux and confirm that no macOS
container remains. Both outcomes require several **distinct** reboots.

### Step 8 — Record, clean up, and recover

Move the passphrase, recovery key, header backups, and redacted state evidence
to protected off-machine storage. Remove temporary credentials and staged
scripts from every surviving volume. Keep the RAM-rescue entry unless a later
reviewed decision removes it.

When macOS is no longer installed or bootable, use
`playbooks/40-recovery.md` from a connected Mac running Linux. A factory macOS
restore is a recovery operation, not a way to preserve the existing Linux
installation.
