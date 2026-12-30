# Supported and tested hardware

For someone about to add a node. It says which machines the maintainers run
today, which are expected to work, which are not supported yet, and how to
check a box before spending an enrollment token on it. Versions as of
2026-10-10: stack v0.2.102, CLI 0.5.89.

## For people

### Tested

These are the combinations the maintainers test on, on current releases.

| OS | Arch | Hardware | Backends observed running | Tier |
|---|---|---|---|---|
| Pop!_OS 24.04 LTS (Ubuntu noble base) | x86_64 | Laptop, NVIDIA RTX 3060 Laptop 6 GB, 64 GB RAM | Ollama (chat and embeddings) | 2 |
| Ubuntu 22.04 (jammy) under WSL2 on Windows | x86_64 | NVIDIA RTX 3080 Laptop 16 GB, 20 GB RAM | vLLM (a 12B 4-bit chat model) | 2 |
| Ubuntu 24.04 (noble) | aarch64 | Raspberry Pi 4 Model B, 4 GB | Ollama embeddings (CPU) | 4 (edge) |
| macOS on Apple M4 | arm64 | Mac mini, 24 GB unified memory | Ollama, native via Homebrew (no Docker) | 2 |

On a Mac, `noo enroll` installs Ollama with Homebrew if it is missing and
registers it as a boot service (a system LaunchDaemon run as the node's user,
with its model store left where it was), so it comes back after a reboot or a
power cut without a login. A Mac never runs Ollama in a container: when the
native Ollama is not running, the node says so (the `native ollama` row of
`noo cluster verify`, and the node's start refusal) and names the fix:
`noo enroll --resume`, run once on the Mac as the node's user (it asks for
sudo and needs no new token).

A Mac enrolled before this keeps its per-user Ollama (it starts only at a
login) until someone runs `noo enroll --resume` on it once: an upgrade or
`noo cluster provision` cannot register the boot service, because the Mac's
applier never runs Homebrew as root. Until then the `native ollama` row
warns "not a boot service yet".

`noo enroll --resume` also writes into the boot service's plist the Ollama
settings the node agent asks for (context length, keep-alive, parallelism and
the like, which come from the node's placements). The agent records them in
`~/noomesh/ollama-env.json`, and `noo enroll --resume` treats that file as
the whole list: the settings it names are written and the ones it no longer
names are removed from the plist. The agent writes the file only after it has read
the node's desired state, so a Mac that already has placements and is enrolled again (or
re-enrolled after a wipe) needs a second `noo enroll --resume` after the agent
is up; the first enroll alone is not enough. Run it again after a placement
change that alters these settings too, or apply the `sudo plutil` commands the
agent prints.

The tier is derived from the facts a node reports; see
[../cli/fleet.md](../cli/fleet.md) for the rule and the override.

### Expected to work, not regularly tested

- Ubuntu 22.04 and 24.04 on bare metal.
- Debian 12 (bookworm) and 13 (trixie).
- Ubuntu derivatives that set `UBUNTU_CODENAME` in `/etc/os-release`: Linux
  Mint, Zorin OS, elementary OS, KDE neon. Host prep resolves a derivative
  to its Ubuntu base by `UBUNTU_CODENAME` and installs Docker from Docker's
  own repository for that base, rather than letting the Docker installer
  guess.
- Raspberry Pi OS (raspbian).
- NVIDIA Jetson (unified memory): tier 1 when CUDA is available and at least
  10 GB is usable.

### Not supported yet

- Fedora, RHEL, Rocky and Arch. Prep falls back to Docker's convenience
  script and prints a warning. It may work, but it is not tested.
- Immutable or atomic distributions (Fedora Silverblue, ChromeOS, NixOS):
  prep installs packages.
- Windows natively. Use WSL2.
- Linux without systemd.
- Devices whose only accelerator is an NPU: there is no runtime for one yet.
- Intel Macs.

### Requirements for every Linux node

- systemd.
- A user with sudo.
- Outbound HTTPS to the controller on `:8080`. The paste joins the tailnet
  by default (`--skip-tailscale` opts out).
- The NVIDIA **driver** already installed when the box has a GPU. Prep
  installs the container toolkit, not the driver.
- Docker and `acl` are installed by prep if missing.
- On a GPU box prep may restart Docker to apply the NVIDIA container toolkit
  configuration, which stops and restarts every container on the machine. It
  does not restart Docker when the running daemon already has the nvidia
  runtime registered and its configuration file is unchanged. When it must, it first prints the names of the
  containers running now. Afterwards it names any that is not running again,
  with the command to start it (`docker start <name>`). It starts none for
  you, and a container that stays down is a warning, not a failed prep.
  `noo onboard` does the same when it installs the toolkit or moves the Docker
  data root: it names the running containers before the restart and any that
  is not running afterwards, and if Docker cannot be listed beforehand it
  restarts anyway and says the comparison could not be made.
- A data root on a disk that is mounted at boot. Drives under
  `/media/<user>/` are mounted by the desktop at login, so a node that
  restarts unattended will not see them: add an `/etc/fstab` entry and point
  `--data-root` at the mount.

### What fits where

Advisory. Three steps: pick a model with `noo models recommended` (it
suggests models for the cluster's hardware tier, or `--tier <n>`), check it
with `noo cluster fit <node> --with <backend> <model>`, then place it with
`noo cluster place <node> <backend> <model>`; add
`--role chat|embed|rerank|decision` to choose the role, and see [../cli/fleet.md](../cli/fleet.md) for the
rest. A placement that is too big for the node is refused. Name a model:
`auto` stands for a model only with the `harness` backend.

| Memory | Place | Example |
|---|---|---|
| 16 GB or more of CUDA VRAM | vLLM, a 12B 4-bit chat model | `noo cluster place <node> vllm <model>` |
| 8 to 12 GB VRAM | Ollama, a 12B model | `noo cluster place <node> ollama <model>` |
| 6 GB VRAM or less | Ollama, a 2B to 4B model, or embeddings only | `noo cluster place <node> ollama <model> --role embed` |
| Pi class (4 GB, CPU only) | Embeddings only | `noo cluster place <node> ollama <model> --role embed` |
| Apple unified memory | Ollama, up to roughly three quarters of RAM | `noo cluster place <node> ollama <model>` |

vLLM also needs a GPU of compute capability 7.5 or newer: the pinned image
(vLLM v0.25.0) is built on CUDA 13.0, which dropped older GPUs such as the
Tesla P40 (6.1), so onboarding does not offer it there, `noo cluster place`
refuses it, and `noo cluster verify` fails its `vllm compute` row; use Ollama
or llama.cpp on that GPU. A refusal rests on a known fact: when the compute
capability cannot be read (an agent older than 0.6.18, no heartbeat yet, or
nvidia-smi failed), the place goes ahead with a warning, the verify row
warns, and onboarding offers vLLM without recommending it.

Embedding runs on an Ollama embedder (`noo cluster place <node> ollama <model>
--role embed`; the controller's own `ollama-embed` and `ollama-embed-cpu`
services are the static ones) and reranking on the llama.cpp GGUF reranker
(`noo cluster place <node> reranker <file>.gguf`, with the file shipped by
`noo cluster sync-model-files`). Both run on CPU or on a GPU the backend
already supports, so neither adds a hardware floor of its own. Text Embeddings
Inference (TEI) was removed in 0.6.30; a node that still has a TEI placement
is handled as described in [the fleet CLI](../cli/fleet.md).

### Check a machine before you enroll it

`noo enroll` runs a preflight before it spends the token. It prints
`prep-check:` lines, one per check, in the form
`prep-check: ok|warn|FAIL <what> — <remedy>`, and ends with
`prep-check: platform=<family> codename=<codename> pkg=<apt|dnf|pacman|none>`.
A `FAIL` stops enrollment before the redeem, so the token is not spent and
the same paste can be re-run once the problem is fixed. A `warn` never
stops anything. `--skip-prep` skips the preflight along with host prep. The
preflight changes nothing on the machine.

To read the same facts yourself:

```sh
grep -E '^(ID|ID_LIKE|VERSION_CODENAME|UBUNTU_CODENAME)=' /etc/os-release
nvidia-smi --query-gpu=name,memory.total --format=csv    # GPU boxes only
```

`UBUNTU_CODENAME` is what prep uses to pick Docker's repository for an
Ubuntu derivative.

### Known issue: Docker from the wrong repository

Fixed in this release for new enrollments. A Pop!_OS box prepped by an older
CLI may have Docker from Docker's **Debian trixie** repository, because
Docker's installer did not recognise the OS and fell back to Debian:

```sh
grep ^deb /etc/apt/sources.list.d/docker.list
# deb [...] https://download.docker.com/linux/debian trixie stable   <- wrong base
```

It works while it works. To move it to the matching Ubuntu repository,
rewrite the file for your Ubuntu base and refresh. This reinstalls Docker
packages on the next upgrade and restarts the daemon, so do it in a
maintenance window:

```sh
. /etc/os-release
sudo sed -i -E "s#linux/debian [a-z]+#linux/ubuntu ${UBUNTU_CODENAME}#" /etc/apt/sources.list.d/docker.list
sudo apt-get update
sudo apt-get install --only-upgrade docker-ce docker-ce-cli containerd.io
```

Check the `grep` output again afterwards. A node that is working does not
need this.

### Getting a device added to the tested list

Open an issue with the `prep-check:` output and your `/etc/os-release`, or
write to `contact@noomesh.ai`.

## For agents

- **Before an enrollment, read; change nothing:** the machine's
  `/etc/os-release` (`ID`, `ID_LIKE`, `VERSION_CODENAME`,
  `UBUNTU_CODENAME`) and, on a GPU box,
  `nvidia-smi --query-gpu=name,memory.total --format=csv`. A machine in
  "Not supported yet" is reported, not attempted.
- **The enroll preflight is the check:** `noo enroll` prints
  `prep-check: ok|warn|FAIL <what> — <remedy>` lines and a closing
  `prep-check: platform=… codename=… pkg=…`. A `FAIL` stops before the
  token is redeemed, so the same paste works once it is fixed; a `warn`
  stops nothing. `--skip-prep` skips the preflight and host prep: only on
  the person's word.
- **Placing:** pick with `noo models recommended`, check with
  `noo cluster fit <node> --with <backend> <model>`, then
  `noo cluster place <node> <backend> <model>` (`--role embed` for
  embeddings only). Always name the model: `auto` is a model only for the
  `harness` backend, and for any other backend it would place a model
  literally named "auto". A placement too big for the node is refused.
  vLLM also needs compute capability 7.5 or newer: a known older GPU is refused (place Ollama or llama.cpp instead),
  an unknown one goes ahead with a warning.
- **The Docker-repository fix** in the known issue rewrites apt sources
  with `sudo` on the node and restarts Docker: the person's, in a
  maintenance window, and only on a node that shows the wrong base.
