---
layout: default
title: Automation status
---

# Automation status

> **Hardware scope:** The M4 Mac Mini is the only hardware tested for this
> repository. Procedures for other Apple Silicon models are unverified and
> must be validated independently before use.

This is a current engineering estimate, not measured code coverage. Percentages
describe the automation work for each playbook, including integration and
validation. They do not remove human safety decisions or imply hardware
validation. No playbook has an approved end-to-end automated run on the M4.
The unit suite passes with three skipped tests; those tests are mock-based and
do not establish cryptsetup, loopback, VM, or M4 validation.

| Playbook | Scriptable in principle | Current implementation | Automation work remaining |
|---|---|---|---|
| **10 — Dual-boot in-memory install** | **70–80%**: layout checks, RAM-environment preflight, LUKS and boot configuration, verification, and evidence collection can be scripted. Typed target confirmation and go/no-go decisions remain manual. | **20–30%**: cryptsetup/configuration primitives, preflight helpers, and registration templates exist. There is no RAM-concurrent dual-boot installer or end-to-end runner. | **70–80%**: implement the RAM-concurrent installer, integrate layout/ESP/boot handling and recovery outputs, add resume and failure cleanup, then complete loopback, VM, independent-review, and M4 gates. |
| **20 — Single-boot in-memory install** | **60–70%**: the same technical stages are scriptable, but whole-disk target selection and macOS erasure require more manual safety gates. | **10–20%**: shared crypto and verification primitives exist. Whole-disk layout, ESP/stub handling, and a RAM-concurrent installer are not implemented. | **80–90%**: build the whole-disk safety case and installer, preserve firmware partitions, integrate ESP/stub/registration, implement rollback and cleanup, and complete all rehearsal and approval gates. |
| **30 — Post-install encryption** | **85–95%**: preflight, RAM rescue, reencryption, recovery material, boot configuration, swap, tripwire, verification, and boot-proof tracking are scriptable. Physical reboot and approval decisions remain manual. | **70–80%**: `tools/gravity-locker.py` implements all 13 stages and `tools/gravity-locker-rehearsal.sh` provides loopback/VM harnesses. Hardware validation is incomplete. | **20–30%**: finish independent behavioral review, resolve every `WARN`/`SKIP`/`FAIL`, prove plain dm-crypt swap across disposal and reboot, complete loopback and same-architecture VM rehearsals, and obtain explicit real-disk approval. Tripwire block mode remains unapproved. |
| **40 — macOS recovery** | **70–80%**: dependency pinning, host preflight, DFU detection, restore orchestration, logging, and post-restore checks can be scripted. Cable connection, power-button timing, and final approval remain manual. | **20–30%**: the playbook contains command sequences and the repository contains reference scripts, but there is no supported current runner with unified guards and reporting. | **70–80%**: package a current runner, add target/ECID confirmation, signed-image and dependency verification, failure cleanup, redacted logs, and restore readback checks; then revalidate the complete automated path on the M4. |
| **100 — ML/LLM optimization** | **80–90%**: package installation, configuration rendering, service setup, version detection, and benchmark collection are scriptable. Workload choice and acceptance of results remain manual. | **10–20%**: the playbook provides commands and configuration examples, but no idempotent optimization runner. | **80–90%**: implement an idempotent runner with platform/package detection, backups, rollback, service verification, and before/after benchmarks; validate each optimization on the target Gravity release. |

## Common gates

- Real-disk partitioning, writes, conversion, registration, and restore remain
  closed until the required rehearsals are green and explicit approval is given.
- Every `WARN`, `SKIP`, and `FAIL` requires resolution and independent review.
- Passphrases, recovery keys, header backups, real UUIDs, hostnames, static IPs,
  and machine-specific identifiers must stay out of committed automation logs.
- Physical actions, typed target confirmation, off-machine recovery storage,
  and final go/no-go decisions cannot be removed by scripting.
