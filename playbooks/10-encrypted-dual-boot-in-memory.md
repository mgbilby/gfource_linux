# Playbook 10 — Dual-boot in-memory: encrypt during Gravity install

> **Hardware scope:** The M4 Mac Mini is the only hardware tested for this
> repository. Procedures for other Apple Silicon models are unverified and
> must be validated independently before use.

> **Outcome:** macOS and Gravity Linux remain installed. FileVault protects
> macOS, and the Gravity root is LUKS2-encrypted during installation from an
> already-bootable RAM Linux environment.

> **No plaintext root:** Unlike post-install conversion, this path must create
> and unlock the LUKS container before copying the Gravity root filesystem to
> the internal disk.

> **Implementation gate:** No validated RAM-concurrent Gravity installer is
> included in this repository. Do not substitute GravityLocker: post-install
> conversion is playbook 30. Do not touch an internal disk until the exact
> RAM-concurrent implementation has passed loopback and same-architecture VM
> rehearsals, every `WARN`, `SKIP`, and `FAIL` is resolved, the evidence has
> been independently reviewed, and a separate explicit real-disk go/no-go has
> been given.

The single-boot install-time path is playbook 20. Post-install conversion is
playbook 30.

## Required starting environment

This path requires an already-bootable RAM Linux environment on the target M4,
with the reviewed Gravity installer, cryptsetup, and boot-configuration tools.
It must be able to access the internal disk while running entirely from RAM.

Apple Silicon cannot boot this environment from an ordinary external Linux
USB stick. If the target does not already have a reviewed, registered RAM
Linux boot path, stop. Do not improvise one from recoveryOS or assume that a
VM can provide raw internal-NVMe access.

## Installer frontends: Swift and Python

| Current Swift rough equivalent | Python/recoveryOS lane |
|---|---|
| The current Swift installer requires full macOS and cannot supply RAM Linux `cryptsetup`. A RAM-concurrent Swift integration would be new and unvalidated. | The 1TR bootstrap can run the Python installer with its bundled runtime, but 1TR also cannot supply `cryptsetup`. It cannot implement this path alone; a separate reviewed RAM Linux crypto integration would be required and does not exist. |

Neither frontend is a drop-in implementation of this RAM-concurrent path.
Both need an external encryption provider and a reviewed installer integration.
The Python/recoveryOS lane is unvalidated and not approved for execution.
RecoveryOS repartitioning remains unapproved and the real-disk gate remains
closed.

## Steps

### Step 1 — Prepare macOS and recovery

1. Complete macOS Setup Assistant and enable FileVault. Save the recovery key
   off-machine.
2. Complete and read back a Time Machine backup.
3. From full macOS, use the reviewed container-resize procedure to create free
   space for Gravity. Re-list disks between operations and match targets by
   size and type, never order. Confirm that macOS still boots afterward.
4. Stage `playbooks/40-recovery.md` from a connected Mac running Linux. Do not
   use recoveryOS for partition edits.

### Step 2 — Boot and validate the RAM environment

Boot the reviewed RAM Linux environment and confirm its architecture, required
commands, installer version, and available space. Re-list disks and identify
every target by size and type, never order. Preserve `Apple_APFS_ISC` (`AF0B`),
`Apple_APFS_Recovery` (`AF0C`), and the reviewed APFS stub (`AF0A`).

Confirm that the running RAM environment is not located on any target partition.
Disconnect unrelated external disks and decline any prompt to initialize an
unknown partition.

### Step 3 — Rehearse the exact install-time implementation

Complete the required loopback and same-architecture VM safety rehearsals on
disposable test volumes. Exercise LUKS creation before the root copy,
crypttab/fstab/BLS generation, initramfs construction, recovery-key and
header-backup handling, interruption recovery, and verification with explicit
root, boot, and ESP paths.

A same-architecture VM can test UEFI → GRUB → initramfs → LUKS unlock → root,
but it cannot validate the Apple stub, graviton, iBoot, or registration chain.
Resolve every `WARN`, `SKIP`, and `FAIL` and obtain independent review of the
redacted evidence.

### Step 4 — Obtain the separate real-disk decision

Stop unless the explicit go/no-go names this dual-boot RAM-concurrent path,
the installer version, and the exact target layout. Approval for playbook 20
or post-install playbook 30 does not carry over.

### Step 5 — Encrypt during the approved installation

Use only the reviewed RAM-concurrent installer. Its required order is:

```text
create the LUKS2 container
→ unlock it in the RAM environment
→ copy the Gravity root into the unlocked mapper
→ write crypttab, fstab, BLS, and dracut configuration
→ generate and inspect the initramfs
→ create the recovery bundle
→ verify the installed root before rebooting
```

The internal disk must never receive a plaintext Gravity root. The current
repository does not provide the installer commands for this sequence; if the
reviewed implementation is unavailable, stop rather than adapting post-install
GravityLocker stages.

### Step 6 — Verify and register

Run the reviewed installation-time verification against the mounted root, boot,
and ESP targets with explicit paths. Resolve every `WARN`, `SKIP`, and `FAIL`
before registration. This verifies the installed system; it is not a separate
image-production workflow.

Boot registration in paired 1TR remains a separate gated operation. After the
approved registration, prove both macOS and encrypted Gravity Linux across
several **distinct** reboots. Save only redacted evidence outside the
repository.

### Step 7 — Store recovery material

Move the passphrase, recovery key, header backups, and redacted verification
evidence to protected off-machine storage. Remove temporary credentials and
installer scripts from every surviving volume. To recover macOS when it is no
longer installed or bootable, use `playbooks/40-recovery.md` from a connected
Mac running Linux.
