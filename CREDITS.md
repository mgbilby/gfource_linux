# Credits and third-party licenses

## License scope

Original `gfource_linux` content is provided under the MIT License in
[`LICENSE`](LICENSE). Third-party code, upstream patch context, submodules,
firmware, artwork, fonts, and external tools are **not relicensed** by that
file. File-level SPDX identifiers and upstream notices control those materials.

Full notices for code directly adapted into this repository are in
[`licenses/`](licenses/). Submodules are exact commit pins rather than copied
source; when initialized, each retains its own license and notice files. The
ignored `dev/installer` nested clone is a local development convenience and is
not tracked or distributed by this repository.

## Directly adapted code

### AsahiLocker

- Source: [`doug445/AsahiLocker` at `0407d7b421363ca7409929c7418f67972fe31db5`](https://github.com/doug445/AsahiLocker/tree/0407d7b421363ca7409929c7418f67972fe31db5).
- Notice: MIT License, copyright (c) 2026 William MacKinnon.
- Use: cmdline merging, boot-source updates, backups, dracut configuration,
  sector and room checks, KDF policy, recovery/header handling, verification
  logic, test scenarios, and the GravityLocker sequence/RAM-rescue model.
- Affected files include `src/luks.py`, `tools/gravity-installer-luks.py`,
  `tools/gravity-locker.py`, `tests/test_luks.py`,
  `tests/test_gravity_locker.py`, and the related documentation.
- Full notice: [`licenses/AsahiLocker-MIT.txt`](licenses/AsahiLocker-MIT.txt).

### Asahi Linux `asahi-scripts`

- Source: [`asahi-scripts` PR #79](https://github.com/AsahiLinux/asahi-scripts/pull/79),
  including [`module-setup.sh` at `f10cb3f7c4d62918803000f88f69314d5b22a123`](https://github.com/AsahiLinux/asahi-scripts/blob/f10cb3f7c4d62918803000f88f69314d5b22a123/dracut/modules.d/91kernel-modules-asahi/module-setup.sh).
- Notice: MIT License, copyright The Asahi Linux Contributors.
- Use: USB, Thunderbolt, and HID driver guidance in `src/luks.py`, retained
  through AsahiLocker's dracut configuration.
- Full notice: [`licenses/Asahi-scripts-MIT.txt`](licenses/Asahi-scripts-MIT.txt).

### Legacy Gravity Linux / Asahi installer

The historical patch series in `pr/installer/` targets the legacy Python
installer at
[`6420623289fe7544cb8589b658355e57f0290fcc`](https://github.com/GravityLinux/installer/tree/6420623289fe7544cb8589b658355e57f0290fcc),
not the current Swift installer. Its upstream license is MIT, copyright (c)
2021 The Asahi Linux contributors. This notice covers the upstream code and
installer-side integration referenced by the patches and
`tests/test_luks.py`.

Full notice: [`licenses/GravityLinux-installer-legacy-MIT.txt`](licenses/GravityLinux-installer-legacy-MIT.txt).

The historical series must not be treated as a patch series for the current
GPL-licensed Swift installer. A new technical and licensing review is required
before porting any of it to that codebase.

## Submodule dependencies at the recorded pins

| Path | Upstream pin | License and notices |
|---|---|---|
| `third-party/gravitylinux/linux` | [`ed3111444eb7fe5570d72005fbaf5cce575911d1`](https://github.com/GravityLinux/linux/tree/ed3111444eb7fe5570d72005fbaf5cce575911d1) | `GPL-2.0 WITH Linux-syscall-note`; other licenses may apply. See upstream `COPYING`, `LICENSES/`, `Documentation/process/license-rules.rst`, and per-file SPDX identifiers. |
| `third-party/gravitylinux/macvdmtool` | [`d57c4850b386fea7c0c7e406addde2703a5f9f29`](https://github.com/GravityLinux/macvdmtool/tree/d57c4850b386fea7c0c7e406addde2703a5f9f29) | Apache License 2.0; see upstream `LICENSE` and source notices. |
| `third-party/gravitylinux/adt-collection` | [`dd901fa9f3d18ec681c0ea338192953ff522aec3`](https://github.com/GravityLinux/adt-collection/tree/dd901fa9f3d18ec681c0ea338192953ff522aec3) | Upstream places the device-tree text under the Unlicense and licenses `tools/` scripts under GPL-2.0-or-later. See `README.md`, `LICENSE.UNLICENSE`, and `tools/LICENSE.GPL2`. |
| `third-party/gravitylinux/installer` | [`9ec73a8e862302f8264e04413781543235614be5`](https://github.com/GravityLinux/installer/tree/9ec73a8e862302f8264e04413781543235614be5) | Current Swift installer: GPL-2.0-only. Its `LICENSE` also retains MIT attribution for referenced/ported routines. Artwork, bootloader, and embedded fonts retain their own licenses. |
| `mesa` | [`20026a58ba995f96b68696d32a09ca1aebe0c832`](https://github.com/GravityLinux/mesa/tree/20026a58ba995f96b68696d32a09ca1aebe0c832) | Core and most Mesa code are MIT, but components and individual files vary. See upstream `docs/license.rst`, `licenses/`, and per-file SPDX identifiers. |

These terms apply to the exact pins above. Updating a submodule requires
rechecking its then-current licenses and notices.

## Other build and runtime dependencies

- The tracked Python code imports the Python standard library and local
  modules only. `tests/test_luks.py` optionally imports the legacy installer's
  `osinstall` module and skips those integration tests when it is unavailable.
  No third-party Python package manifest is present.
- Scripts invoke external system tools, including `cryptsetup`, `dracut`,
  Btrfs tools, OpenSSH, and macOS `diskutil`. Those tools are not vendored or
  relicensed here; their own licenses apply.
- The documentation site configures Jekyll, `jekyll-relative-links`, and
  `jekyll-sitemap` as build-time dependencies. They are not vendored in this
  repository and retain their own licenses.

## Project names and trademarks

Gravity Linux, Asahi Linux, Mesa, Apple, and other project or product names
belong to their respective owners. Their use here is descriptive and does not
imply affiliation, endorsement, or trademark ownership.
