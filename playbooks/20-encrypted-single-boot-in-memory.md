# Playbook 20 — Single-boot in-memory: encrypt during Gravity install

> **Hardware scope:** The M4 Mac Mini is the only hardware tested for this
> repository. Procedures for other Apple Silicon models are unverified and
> must be validated independently before use.

> **Outcome:** Gravity Linux is the only installed user operating system.
> macOS and its APFS container are replaced, and the Gravity root is
> LUKS2-encrypted during installation from an already-bootable RAM Linux
> environment.

> **No plaintext root:** The LUKS container must exist and be unlocked before
> the Gravity root filesystem is copied to the internal disk.

> **Implementation gate:** No validated whole-disk RAM-concurrent Gravity
> installer is included in this repository. Post-install GravityLocker is
> playbook 30 and is not a substitute. All real-disk operations require green
> loopback and same-architecture VM rehearsals, resolution of every `WARN`,
> `SKIP`, and `FAIL`, independent evidence review, and a separate explicit
> real-disk go/no-go.

The dual-boot install-time path is playbook 10. Post-install conversion is
playbook 30.

## Installer frontends: Swift and Python

| Current Swift rough equivalent | Python/recoveryOS lane |
|---|---|
| The current Swift installer requires full macOS and cannot supply RAM Linux `cryptsetup`. A whole-disk RAM-concurrent Swift integration would be new and unvalidated. | The 1TR bootstrap can run the Python installer with its bundled runtime, but 1TR also cannot supply `cryptsetup`. It cannot implement this path alone; a separate reviewed RAM Linux crypto integration would be required and does not exist. |

Neither frontend is a drop-in implementation of this whole-disk RAM-concurrent
path. The Python/recoveryOS lane is unvalidated and not approved for execution.
RecoveryOS repartitioning and macOS erasure remain unapproved, and the
real-disk gate remains closed.

## Steps

### Step 1 — Back up and stage recovery

Complete and read back a Time Machine backup, save the FileVault recovery key
off-machine, and stage `playbooks/40-recovery.md` from a connected Mac running
Linux. Do not continue if macOS must be preserved or the recovery inputs are
unavailable.

### Step 2 — Establish the RAM starting environment

Before erasing macOS, boot an already-available, reviewed RAM Linux
environment on the target. It must contain the exact whole-disk installer and
must be running entirely from RAM while accessing the internal disk.

An ordinary external Linux USB stick is not an Apple Silicon boot path, and a
VM cannot raw-access internal NVMe. If this starting environment does not
already exist, stop; do not improvise one from recoveryOS.

### Step 3 — Rehearse the exact whole-disk implementation

Complete the required loopback and same-architecture VM safety rehearsals on
disposable test volumes. Exercise the complete layout and installation,
including preservation of `Apple_APFS_ISC` (`AF0B`) and
`Apple_APFS_Recovery` (`AF0C`), handling of the APFS stub, ESP and `/boot`,
LUKS creation before the root copy, boot-configuration generation, recovery
material, interruption recovery, and explicit-path verification.

Resolve every `WARN`, `SKIP`, and `FAIL` and obtain independent review. A VM
cannot validate the Apple-specific boot chain or registration.

### Step 4 — Obtain the separate real-disk decision

Stop unless the explicit go/no-go names this single-boot RAM-concurrent path,
the installer version, and the exact whole-disk layout. Approval for playbook
10 or post-install playbook 30 does not carry over.

### Step 5 — Encrypt during the approved installation

Use only the reviewed whole-disk RAM-concurrent installer. It must exclude the
macOS container and follow this order:

```text
create and verify the reviewed partition layout
→ create and unlock LUKS2 before the root copy
→ copy Gravity root into the mapper
→ write crypttab, fstab, BLS, and dracut configuration
→ generate and inspect the initramfs
→ create the recovery bundle
→ verify the installed root with explicit root, boot, and ESP paths
```

The current `tools/m4-install/` automation has no validated whole-disk
RAM-concurrent mode. Do not run it with no phase or `all`, and do not adapt its
dual-boot `partition` phase. If the reviewed installer is unavailable, stop.

### Step 6 — Register and verify the single-boot result

Complete the separately gated registration in paired 1TR using the reviewed
stage-1 object. Prove encrypted Gravity Linux across several **distinct**
reboots, confirm that no macOS APFS container remains, and verify that `AF0B`,
`AF0C`, and the reviewed stub are intact.

Run the reviewed installation-time verification with explicit root, boot, and
ESP paths. Exit status 0 does **not** clear an earlier `WARN` or `SKIP`;
resolve every result and save only redacted evidence outside the repository.

### Step 7 — Clean up and recover

Move the passphrase, recovery key, header backups, and redacted verification
evidence off-machine. Remove temporary credentials and installer scripts from
all surviving volumes. To recover macOS when it is no longer installed or
bootable, use `playbooks/40-recovery.md` from a connected Mac running Linux. A
factory macOS restore replaces the current installation; it is not a dual-boot
fallback.
