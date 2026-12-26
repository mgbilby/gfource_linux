# Playbook 100 — Optimize a completed M4 Gravity Linux installation

> **Hardware scope:** The M4 Mac Mini is the only hardware tested for this
> repository. Procedures for other Apple Silicon models are unverified and
> must be validated independently before use.

Post-install optimization for a Gravity Linux installation on the tested
M4 Mac Mini that is already installed, booting, and encrypted as
desired. Encryption during installation is covered by playbook 10 for
dual-boot and playbook 20 for single-boot. Post-install encryption is covered
by playbook 30.

This guide focuses on GPU and machine-learning/LLM workloads. The current
baseline is the [Gravity Linux M4 Alpha release/progress update](https://gravitylinux.org/blog/m4-release/),
which announces Vulkan 1.4, D3D12, a rewritten GPU kernel driver, external
USB-C displays, and AAA gaming. Those are upstream release claims: verify them
on your exact machine and release before relying on them.

## What the M4 gives you on Linux (and what it doesn't)

**Available:**
- **Unified memory** — CPU and GPU share one memory pool with no
  copy step. For LLMs this is the single biggest advantage: a model that
  fits in RAM can be inference-mapped directly into GPU address space
  (`mmap`'d GGUF weights), avoiding the weight-duplication problem that
  discrete-GPU machines suffer.
- **Vulkan 1.4 and D3D12 on the current M4 Alpha** — upstream announces a
  rewritten GPU kernel driver and AAA gaming support. Earlier Honeykrisp and
  `asahi/apple9` Mesa work is useful lineage, but it is not a substitute for
  checking the driver shipped by your release.
- **Hardware AES** (ARMv8 crypto extensions) — dm-crypt/LUKS2 runs at
  several GB/s, so an encrypted root costs effectively nothing for
  model-loading workloads (see Playbook 10).
- **GPU firmware** — the Linux driver depends on firmware supplied through
  the Apple boot chain. Keep the stub and firmware partitions intact while
  troubleshooting graphics; do not remove them to "clean up" the disk.

**Not available or not validated — do not assume these:**
- **CUDA** — NVIDIA-only; no aspect of the Apple GPU exposes it.
- **Metal / MPS** — macOS-only; PyTorch's `mps` device does not exist on
  Linux.
- **MLX** — available on Linux via `omarchy-mlx` (see Step 4b); treat as
  experimental until proven on your build.
- **ANE (Apple Neural Engine)** — Linux support depends on `omarchy-mlx`
  backends. Treat as experimental until proven on your build.
- **OpenCL** — do not assume acceleration. Verify the actual backend;
  frameworks can silently fall back to CPU when OpenCL is unavailable.

Rule of thumb: do not assume CUDA, MPS, or OpenCL acceleration on Apple
Silicon Linux. Verify the backend that a guide or framework actually uses.

## Current Alpha GPU and gaming baseline

The [M4 Alpha announcement](https://gravitylinux.org/blog/m4-release/) reports:

- Vulkan 1.4 and D3D12, with a rewritten GPU kernel driver.
- The M4 Mac mini is listed as core-team tested; other devices may be untested
  and gated behind the installer's Developer Mode flag.
- External monitors over USB-C. Display output is reported on tested devices;
  some Thunderbolt 4 USB/PCIe tunneling features are limited to base M4.
- AAA Windows/x86 games through Wine, DXVK/vkd3d-proton, FEX, and P3S.
  Translation adds overhead, and Apple Silicon's disabled x86 compatibility
  features can make load/store translation more expensive.
- HDR may be unreliable while the DCP driver is refactored, and power use may
  be slightly higher than macOS.

For an existing installation, upstream's announced update path is:

```bash
sudo dnf update --refresh
sudo dnf install steam
```

Use the release's own documentation for package availability and any
Developer Mode requirement on untested hardware.

## Step 1 — verify the GPU is actually up

```bash
ls -l /dev/dri/by-path/
vulkaninfo --summary
```

On a current M4 Alpha installation, expect a hardware Apple GPU and Vulkan
1.4; on older installations, record the actual API version rather than
forcing a 1.4 expectation. `vkcube` (mesa-demos) should render when installed.
If `vulkaninfo` reports `lavapipe`/`llvmpipe`, you are on software rendering:
check the release's GPU driver, kernel, and firmware before changing Mesa.
Useful diagnostics include `dmesg | grep -Ei 'agx|gpu|drm'`.

## Step 2 — use the release driver before building Mesa

Start with the driver and Mesa shipped by your Gravity release. The current
Alpha announcement is Vulkan 1.4; older Honeykrisp/`asahi/apple9` build
instructions should not be treated as the default for that release.

```bash
sudo dnf update --refresh
vulkaninfo --summary
```

Only build a custom Mesa when you have a specific, release-compatible reason.
A userspace Mesa build cannot fix a missing or incompatible kernel GPU driver
or firmware. For Honeykrisp-based installations, verify Zink/OpenGL behavior
on the actual driver and check each PR's release compatibility.

## Step 3 — LLM inference (llama.cpp, Vulkan backend)

The practical stack for Apple Silicon Linux. The Vulkan backend can use the
hardware driver verified in Steps 1–2 and benefits directly from unified memory:

```bash
sudo dnf install -y git cmake python3 python3-pip vulkan-headers vulkan-tools
git clone --recurse-submodules https://github.com/ggml-org/llama.cpp
cd llama.cpp
cmake -B build -DGGML_VULKAN=1
cmake --build build --config Release -j$(nproc)
./build/bin/llama-server \
  -m /path/to/model.gguf -ngl 99 \
  --host 127.0.0.1 --port 8080
```

- `-ngl 99` offloads all layers to the GPU; with unified memory there
  is no VRAM cliff, only RAM. If the model fits in RAM, it fits.
- **Quantization is how you exploit unified memory**: on a 16 GB
  machine, Q4_K_M puts a ~7B-parameter model comfortably in RAM with
  room for context; Q8/Q6 when memory allows. Measure, don't guess:
  `llama-bench` for tokens/s per quantization.
- `mmap` is on by default: weights are paged in from disk lazily;
  with an NVMe internal disk the first-token latency after cold start
  is disk-bound — the LUKS layer's overhead is negligible
  (hardware AES), so no need to keep models on an unencrypted volume.

**ollama** users: ollama bundles its own llama.cpp; confirm its backend
is Vulkan (`ollama ps` / logs) and that it sees the hardware Vulkan device,
not `lavapipe` — otherwise it runs CPU-only.

## Step 4 — speech and image models

Same pattern, same backend:

```bash
# whisper.cpp
cmake -B build -DWHISPER_VULKAN=1
# stable-diffusion.cpp
cmake -B build -DSD_VULKAN=1
```

Both use the ggml Vulkan path; expectations scale like llama.cpp —
good single-stream inference, not a training rig.

## Step 4b — MLX on Linux (omarchy-mlx)

[omarchy-mlx](https://github.com/aurora-silicon/omarchy-mlx) provides
MLX-compatible **Vulkan and ANE backends** for Apple Silicon running Linux.
This path is experimental and is not validated by the M4 Alpha announcement.
Verify compatibility with your actual kernel, GPU driver, and Mesa before
building; do not assume older Honeykrisp instructions or bf16 claims apply
unchanged.

## Step 5 — PyTorch reality

- **Training**: the M4 Alpha announcement does not announce an accelerated
  PyTorch training backend. Do not build NVIDIA container stacks or assume
  one exists; use another machine for training unless you have verified a
  specific backend on your release.
- **Inference**: for transformer models, llama.cpp-family tooling may beat
  CPU PyTorch substantially, but benchmark it on your driver. For other
  architectures, PyTorch CPU inference is fine and benefits from the ARM
  crypto extensions for
  pre/post-processing and high memory bandwidth.
- Keep an eye on IREE (MLIR) — its Vulkan backend works on conformant
  Vulkan implementations and is the most plausible path to
  GPU-accelerated PyTorch-adjacent compute on this stack; test before
  committing to it for anything serious. For Apple-framework MLX
  models, prefer Step 4b over IREE.
- **PyTorch's `mps` device does not exist on Linux** — CUDA containers
  and MPS branches will not work; do not build them.

## Step 6 — memory and crypto interactions

- **Swap**: prefer **zram** (RAM-compressed) over disk swap; with LUKS
  disk swap also works fine (hardware AES), but zram keeps model paging
  off the disk entirely.
- Keep `luks,discard` in crypttab (see the encryption playbooks) so `fstrim` reclaims
  deleted model files; SSD write amplification on multi-GB model churn
  is the real cost, and trim is the mitigation.
- Model caching: `~/.cache` grows fast — place it on the root filesystem
  (it's the big LUKS partition in the dual-boot layout) rather than any
  small `/boot`-adjacent volume.

## Step 7 — power and thermals

```bash
cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor
sensors 2>/dev/null || cat /sys/class/thermal/thermal_zone*/temp
```

- If a `performance` governor is available, pin it for long batch
  inference jobs; for interactive chat serving, `schedutil` is usually
  indistinguishable and cooler.
- The Mac mini's thermal envelope is the sustained-throughput limit for
  GPU inference — a model that benchmarks at X tokens/s cold will settle
  lower after minutes. Benchmark warm, for 5+ minutes, before comparing
  quants or builds.
- Upstream also reports slightly higher power consumption than macOS on the
  M4 Alpha; include power draw in benchmarks, not just tokens/s.

## Verification checklist

```bash
vulkaninfo --summary          # hardware Apple GPU, not lavapipe
# Current M4 Alpha baseline: Vulkan 1.4; older releases may differ
llama-bench -m model.gguf     # tokens/s, warm
free -h; zramctl              # memory headroom, zram active
cat /proc/crypto | grep -A1 aes   # hardware AES in use
df -h / && sudo fstrim -v /   # trim works through LUKS
```

## Sources and credits

- [Gravity Linux M4 release/progress update](https://gravitylinux.org/blog/m4-release/)
  — source for the Vulkan 1.4, D3D12, rewritten GPU driver, external-display,
  gaming, and known-limitation baseline above.
- `mesa/` submodule of this repo — Honeykrisp-based
  `GravityLinux/mesa` work, including the asahi `apple9` bring-up
  ([GravityLinux/mesa PR #3](https://github.com/GravityLinux/mesa/pull/3))
  and Zink fixes ([PR #2](https://github.com/GravityLinux/mesa/pull/2)).
  Check current release compatibility before building it.
- [omarchy-mlx](https://github.com/aurora-silicon/omarchy-mlx) — MLX-compatible
  Vulkan and ANE backends for Apple Silicon Linux.
- [llama.cpp](https://github.com/ggml-org/llama.cpp) — Vulkan backend,
  `llama-bench`, unified-memory-friendly mmap loading.
- [Asahi Linux](https://asahilinux.org) — background for the Asahi-derived
  stack; current Gravity release notes take precedence for M4 Alpha capabilities.
