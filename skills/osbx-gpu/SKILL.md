---
name: osbx-gpu
description: Use when work in an osbx sandbox needs an NVIDIA GPU, even if the user just says "train this in a sandbox", "run the model on the GPU", "CUDA isn't available" or "nvidia-smi fails". Covers choosing GPUs (`--gpus`), checking the host (`osbx gpu`, `osbx gpu test`), the CUDA agent image, and fixing sandboxes that see no GPU.
license: Apache-2.0
compatibility: osbx 0.1 on Linux with an NVIDIA driver, a CDI spec and Docker CDI support. GPUs are an osbx addition; sbx has no equivalent.
---

# osbx: GPUs in sandboxes

osbx passes NVIDIA GPUs into sandboxes through CDI. Inside, the sandbox gets
only the `/dev/nvidia*` device nodes; it stays non-root, behind the egress
proxy. Creating and driving sandboxes lives in `osbx-lifecycle`.

## Inside a sandbox

When `SANDBOX_NAME` is set, check device visibility with `nvidia-smi -L`.
The CUDA version in `nvidia-smi` is the maximum the driver supports. Check
`CUDA_VERSION` for the image version and `nvcc --version` for the compiler.
Report the sandbox name, failing operation and minimum GPU or toolkit
requirement. Give the user the corresponding host commands.

For example, to compile CUDA 13 code, the user can launch a new development
sandbox from the project directory on the host. Choose an unused name and
keep the current sandbox for its saved work.

```sh
osbx image build --tag osbx/gpu-agent:cu130-devel --cuda-image nvidia/cuda:13.0.3-cudnn-devel-ubuntu24.04
osbx run --name dev-cu130 -t osbx/gpu-agent:cu130-devel --gpus 1 t3 .
```

For `osbx env run`, set `sandboxOptions.template` to the built image tag
and `sandboxOptions.gpu` to `true` for all GPUs in a new environment.

## Check the host first

```sh
osbx gpu                 # host GPUs and their CDI device names
osbx gpu test            # nvidia-smi in a throwaway sandbox
```

`osbx gpu test` passing means the whole chain works. When `osbx gpu` lists
no CDI devices, the host lacks a CDI spec: that is a host setup step for the
user (`sudo nvidia-ctk cdi generate --output=/etc/cdi/nvidia.yaml`, or
`hardware.nvidia-container-toolkit.enable = true` on NixOS).

## Choose GPUs at creation

GPUs are fixed when a sandbox is created. To change them, remove and
recreate it (the live workspace survives; the sandbox home does not).

| `--gpus` | Sandbox gets |
|---|---|
| `all` (default) | every local GPU |
| `default` | one GPU chosen by the driver |
| `N` | N GPUs |
| `device=0,2` | exactly those devices (indexes from `osbx gpu`) |
| `none` | no GPU |

```sh
osbx --no-input create shell ~/src/model --name train-box --gpus device=1 -m 64g
osbx --no-input exec train-box nvidia-smi
osbx ls --json            # the `gpus` field shows each sandbox's request
```

The default comes from the `sandbox.gpus` setting (`OSBX_GPUS`). When several
sandboxes share the host, give each `device=…` rather than `all`, so
workloads do not compete for the same GPU.

## The CUDA image

The default image (`osbx/gpu-agent:latest`) is built from
`nvidia/cuda:*-cudnn-runtime-ubuntu24.04` with Python 3, `uv`, Node, `mise` and the
agents. It has the CUDA runtime and cuDNN, not the full toolkit (`nvcc`).

- **Python frameworks:** install into the workspace, e.g.
  `uv venv && uv pip install torch`. The *balanced* policy allows PyPI and
  the PyTorch download hosts; add others with `osbx policy allow network`.
- **Other tool versions:** a workspace `mise.toml` / `.tool-versions` is
  provisioned at create (`mise install`, then its bootstrap task); add more
  with `mise use python@3.11`.
- **Packages or tools for every sandbox:** put a mise config with
  `[bootstrap.packages]` (`"apt:NAME" = "latest"`) and `[tools]` in
  `~/.config/osbx/image/mise/NAME.toml` (or pass `--mise-config FILE`) and
  run `osbx image build`.
- **Other CUDA versions or `nvcc`:** rebuild the image on another base,
  `osbx image build --cuda-image nvidia/cuda:12.6.3-cudnn-devel-ubuntu24.04`,
  or pass any CUDA image with `-t IMAGE` at creation.
- Model caches (`HF_HOME`, `TORCH_HOME`) default to the sandbox home, which
  is lost on `rm`. Point them into the workspace to keep downloads.

## No GPU inside the sandbox

Work down this list; the first failing check is the cause.

1. `osbx ls --json`: is `gpus` for the sandbox `none` or empty? It was
   created without GPUs: recreate it with `--gpus`.
2. `osbx gpu test`: does a fresh sandbox see the GPU? If not, the problem
   is the host (driver or CDI spec); `osbx diagnose` names it.
3. `osbx exec SANDBOX nvidia-smi` works but the framework sees no GPU: the
   framework build does not match the driver's CUDA version (`nvidia-smi`
   shows the maximum it supports). Install a matching wheel.
