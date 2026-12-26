## Summary

- Preserve the recovered LUKS partition-type support: `type: luks` maps to
  the Linux LUKS GPT GUID `CA7D7CCB-63ED-4C53-861C-1742536059CC`, with
  fail-closed partition selection.
- Add `tools/gravity-luks.py` with two Linux-side workflows:
  - `create-image` builds an encrypted root image before the macOS installer
    raw-writes it.
  - `migrate` copies an installed system into a separate LUKS2 target while
    preserving the original root and boot entries.
- Create LUKS2 containers with `aes-xts-plain64`, 512-bit keys, and Argon2id.
  Passphrases are entered interactively or read from an owner-only key file
  and passed over stdin, never in command arguments or logs.
- Generate Fedora-aligned configuration: `discard,x-initrd.attach` in root
  crypttab entries, mapper-backed fstab entries with Btrfs subvolumes
  preserved, `rd.luks.uuid=luks-<UUID>`, new dracut initramfs files, and BLS
  entries.
- Validate encrypted OS templates before partitioning. LUKS partitions
  require a prebuilt image and matching mapper/UUID metadata; operations
  requiring a macOS mount are rejected.
- Document the architecture, template format, passphrase handling, migration
  procedure, and recovery constraints in `docs/luks-image-preparation.md`
  and the repartitioning runbook.

## Architecture

macOS cannot provide Linux dm-crypt, so it does not create or mount LUKS
devices. Linux prepares the encrypted image and its boot configuration; the
macOS installer validates metadata and performs only the raw block write.
The Apple Silicon chain remains APFS stub -> plaintext ESP -> plaintext
`/boot` -> initramfs -> LUKS mapper -> Btrfs root. The LUKS root is a bare
GPT partition, not a volume inside APFS.

The implementation follows Fedora 44's ordering: create the encrypted
storage layer before payload installation, write fstab/crypttab afterward,
collect storage boot arguments, and regenerate initramfs last. References
consulted were Anaconda 44.35, Blivet 3.13.0, and dracut-ng 102.

## Safety properties

- Migration refuses mounted targets, the current root device, undersized
  targets, and targets with existing filesystem signatures.
- Separate unhandled data filesystems and swap are rejected instead of being
  left on the old unencrypted root.
- Migration creates new `*-luks.conf` entries and does not select a default
  or reclaim the old root.
- Image creation refuses existing outputs and removes incomplete outputs on
  failure.
- Cleanup retries failed unmounts, mapper closes, and loop detaches.
- Manifests contain UUIDs and SHA-256 hashes, never passphrases. Shared
  default passphrases are explicitly unsupported for publication.

## Verification

- `PYTHONPATH=src:. python3 -m unittest discover -s tests` — 51 tests pass.
- `PYTHONPATH=src:. python3 -m unittest tests.test_luks tests.test_partition_selection`
  — 28 focused tests pass.
- `python3 -m py_compile src/luks.py src/osinstall.py tools/gravity-luks.py tests/test_luks.py`
  — passed.
- `git diff --check` — passed.
- Tests cover template validation, secret handling, crypttab/fstab/BLS
  rewriting, command ordering, image sizing, migration target refusal,
  manifest generation, subvolume validation, and cleanup retries.

Block-device, mount, and chroot operations are mocked in unit tests. No
encrypted image was built and no M4 boot test was performed in the
development sandbox; those remain required integration/hardware validation
steps before release.
