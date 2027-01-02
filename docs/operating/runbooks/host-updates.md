---
title: "Host updates"
domain: "operations"
---

# Host updates

How to update the operating system on the controller and the nodes without
taking the mesh down. The short version: everyday packages update freely;
the **platform** packages — kernel, GPU driver, Docker, Tailscale — are held
on every Linux node and released one node at a time, a canary first and the
controller last.

This exists because a routine `apt upgrade` on a controller can move the
kernel, the NVIDIA driver, Docker, compose and Tailscale in one run. Tailscale
can restart into a silent control-plane stall, the next boot can hang on the
new kernel, and the fallback kernel may have no GPU driver. Recovery then
needs hands at the console and several reboots.

## For people

### Two classes of package

| Class | What | How it updates |
|---|---|---|
| everyday | libraries, applications, the desktop, security fixes | freely, any time, on any node |
| platform | kernel meta-packages, the NVIDIA driver and container toolkit, Docker (`docker-ce`, `-cli`, compose, buildx, `containerd.io`), `tailscale` | held; released on purpose, one node at a time |

The platform set is what the stack depends on: compose 2.40 or newer, a GPU
runtime the backends can use, and Tailscale for the tailnet bind and the
`ts.net` door. A Docker upgrade also restarts every container on the node.

### Hold the platform packages (once per Linux node)

The package names differ by distribution and install (Pop!_OS ships
`linux-system76`; Ubuntu `linux-generic`, or the HWE variants
`linux-generic-hwe-<release>` with `linux-image-` and `linux-headers-` twins,
sometimes for two releases at once and sometimes `-edge`; Ubuntu on a
Raspberry Pi `linux-raspi`; Raspberry Pi OS its own kernel packages; and
lowlatency, virtual, oem and cloud flavours), so hold whatever of the set is
installed rather than a fixed list. The set includes the prebuilt NVIDIA module
meta-package (`linux-modules-nvidia-<n>-generic`, with `-hwe-<release>` on an
HWE install):

```sh
dpkg-query -W -f='${Package}\n' \
  | grep -E '^(linux-((image-|headers-)?(generic|lowlatency|virtual)(-hwe-[0-9.]+(-edge)?)?|(image-|headers-)?(oem-[0-9.]+[a-z]?|aws|azure|gcp|raspi)|system76)|linux-image-rpi.*|raspberrypi-kernel|linux-modules-nvidia-[0-9]+(-open|-server)?-(generic|lowlatency)(-hwe-[0-9.]+(-edge)?)?|nvidia-(driver|dkms|utils|kernel-common|kernel-source)-[0-9]+|system76-driver-nvidia|nvidia-container-toolkit(-base)?|libnvidia-container(1|-tools)|docker-ce(-cli)?|docker-(compose|buildx)-plugin|containerd\.io|tailscale)$' \
  | xargs -r sudo apt-mark hold
apt-mark showhold
```

`sudo apt upgrade` then lists these as "kept back". That is the point; it is
not an error.

**Hold the kernel and the NVIDIA packages together.** The prebuilt NVIDIA
module of a new kernel needs the `nvidia-kernel-common` of its own driver
build, which can be newer than the one a hold keeps. If only the NVIDIA
userspace is held, a kernel meta-package keeps installing newer kernels whose
module package cannot install: the next boot has no GPU driver. `noo cluster verify`
shows it as `gpu driver` failing for the next boot, `next boot` naming
a kernel that has not been booted, and a `holds` row that names the kernel
meta-packages it finds unheld. Two ways out:

- **Keep the pairing (stay on the kernel the driver matches).**
  1. Dry-run the removal of the newer kernel: `sudo apt -s remove
     linux-image-<new> linux-headers-<new> linux-modules-<new>
     linux-<meta-packages>` (the per-version packages of that kernel, and the
     unheld kernel meta-packages). Read the list: it must contain only that
     kernel version and the kernel meta-packages.
  2. Read the dry run's "no longer required" list. Anything the meta-package
     had pulled in that must stay (CPU microcode packages such as
     `amd64-microcode` and `intel-microcode`, the thermal daemon `thermald`)
     is marked as manually installed first: `sudo apt-mark manual <packages>`.
     Do this before any `autoremove`.
  3. Run the removal without `-s`, hold the NVIDIA module meta-package
     (`sudo apt-mark hold linux-modules-nvidia-<n>-generic[-hwe-<release>]`),
     and run the hold command above so every kernel meta-package that remains
     is held.
  4. After the removal the default boot entry is the newest kernel that
     remains, which may not be the one running. `noo cluster verify <node>`
     shows it in the `next boot` row (a `!` there means a kernel that has not
     been booted on this node); reboot into it when it is the one you want.
- **Move both forward.** Treat the kernel and the NVIDIA packages as one
  update on a canary, with the steps under "Release a platform update": unhold
  the kernel meta-packages and the NVIDIA packages together, upgrade, reboot,
  verify, then hold them all again on that node and move to the next.

**The Docker that `noo onboard` installs is already held.** When the wizard
installs Docker itself (get.docker.com, on apt systems), it holds the Docker
packages that install added, so an unattended upgrade cannot restart dockerd
(a dockerd restart restarts every container). It holds only what it
installed: a Docker that was on the machine before is never held, and its
summary says "not held: it was already installed". What it held is recorded
in `/etc/noo/onboard-docker-holds`; the `holds` row of
`noo cluster verify <node>` on that machine shows the set and says onboard
placed it, and `noo offboard` releases exactly that set. Onboard installs
Docker only where apt is, so on dnf or zypper systems it holds nothing.

### Taking a Docker security update

A hold is not "never update". To take a Docker update on purpose (the
controller last, as below), with the packages onboard's summary or the
`holds` row names:

```sh
sudo apt-mark unhold docker-ce docker-ce-cli containerd.io docker-compose-plugin docker-buildx-plugin
sudo apt-get update
sudo apt-get install --only-upgrade docker-ce docker-ce-cli containerd.io docker-compose-plugin docker-buildx-plugin
noo cluster verify <node>
sudo apt-mark hold docker-ce docker-ce-cli containerd.io docker-compose-plugin docker-buildx-plugin
```

The upgrade restarts dockerd, and with it every container on that machine;
the stack comes back by itself. Hold again even when verify shows a problem:
the hold is what keeps the next unattended run from moving Docker again.
Only apt is held for now: on dnf or zypper, Docker updates with the system
unless you lock it yourself (`dnf versionlock`, `zypper addlock`).

Not covered here: a **WSL2** node's kernel and GPU driver come from Windows
(update them through Windows Update and the NVIDIA Windows driver, on the same
canary-first rule); a **macOS** node has no apt, and its agent updates with
the `noo` CLI.

### Release a platform update

1. **Pick a canary**: a worker whose loss does not stop anything, with the
   same kind of GPU as the nodes that will follow (an NVIDIA node for an
   NVIDIA driver change).
2. **Unhold only what you are moving** on the canary, upgrade, and reboot:
   ```sh
   sudo apt-mark unhold <packages>
   sudo apt upgrade
   sudo reboot
   ```
3. **Verify** from the controller:
   ```sh
   noo cluster verify <canary>
   ```
   Every row should pass. Besides the node's own invariants, `verify` reads
   what the node's `noo-hostd` reports about the host: which kernel the next
   boot runs (`next boot`), whether the NVIDIA module exists for it and for
   the fallback entry (`gpu driver`), whether the EFI System Partition has room
   and holds an intact copy of the next boot's initramfs (`boot partition`;
   FAIL on a truncated copy, WARN on a full ESP or an outsized initramfs from
   uncompressed DKMS modules; the FAIL remedy pins a known-good entry with
   `bootctl set-default` FIRST and says not to run `kernelstub` while the ESP
   lacks room, because kernelstub rotates the `*-previous` fallback copies),
   whether the platform packages are held
   (`holds`), and whether Tailscale is connected to its control plane and not
   just to its peers (`tailnet control`). On the node: `nvidia-smi` lists the GPU (NVIDIA
   nodes), `tailscale status` shows the node online, and
   `journalctl -u tailscaled | grep "long-poll timed out"` is empty.
4. **Let it run for a day.** A Tailscale stall can take minutes
   to appear, and nothing on the noomesh side notices it.
5. **The other workers**, one at a time, verifying each.
6. **The controller last**, when someone is at its console, after the
   pre-reboot check below.
7. **Re-hold** on every node: run the hold command again.

### Before rebooting the controller

`noo cluster verify <controller-node>` answers most of this: the `next boot`,
`gpu driver`, `boot partition`, `holds` and `tailnet control` rows are the checks below, read
from the node itself.

- **The fallback kernel is the one running now.** On Pop!_OS the boot menu's
  "oldkern" entry is whatever kernelstub last moved there, and it can
  be a kernel with no NVIDIA module. Before a kernel change, record the
  running kernel (`uname -r`) — if the new one fails, that is the entry to
  boot, and
  ```sh
  sudo kernelstub -k /boot/vmlinuz-<running> -i /boot/initrd.img-<running>
  ```
  makes it the default again.
- **The GPU driver is built for the new kernel.** `dkms status` lists the
  NVIDIA module against it. Necessary, not sufficient: a module can be
  built and the boot still hang. Only the canary proves a kernel and driver
  pair boots.
- **The tailnet bind survives the boot order.** With `NOO_BIND_MODE=tailnet`,
  `noo doctor exposure` must not report `boot_safe: false`; if it does, it
  prints the one-line sysctl that fixes it.

### If the controller does not come back

1. At the console: if it is stuck on the logo, press **Esc** to see the boot
   messages.
2. Power off, power on holding **Space** (Pop!_OS, systemd-boot) and choose
   the previous kernel. If that also hangs, press **e** on the entry and add
   `nomodeset` to boot without the GPU driver.
3. Once up, make the known-good kernel the default (kernelstub, above) and
   read the failed boot with `journalctl -b -1`. A boot that hung before the
   root filesystem mounted leaves no journal at all.
4. The stack restarts on its own. `noo cluster verify` confirms every node
   reconnected; `docker ps -a` shows any backend left in `Created` by a boot
   without the GPU driver (safe to remove).

### If the GPU does not answer when the stack starts

`noo stack start` asks `nvidia-smi` about the card first. When the driver is
installed and cannot read its card, the launcher prints "the NVIDIA driver lost
the GPU" and goes on without it: `nvidia-exporter` is left out, and the start
exits 0 once the rest is up. On the standalone profile the main embedder
(`ollama-embed`) starts on CPU; it, and any chat model it serves, then answers
more slowly. A controller profile has no `ollama-embed`, and its GPU tier
services are not started while the card cannot be read. Reboot the host to get
the GPU back, then run `noo stack start`: once the card answers, that start puts
the embedder back on the GPU and brings the exporter up. If the card answers
again without such a start, the gateway moves both back by itself
([below](#how-the-gateway-moves-them-back)).

`noo stack restart` recreates an embedder made for the GPU on CPU and restarts
the other services as they are. If the embedder cannot be recreated, the others
are still restarted and the command names it and exits non-zero.

The launcher records what it left without the GPU in `.noo-gpu-degraded` in the
install directory, one line per service: the service, `lost` (the driver
cannot read its card) or `held` (the GPU did not answer when the container
started), and the unix time it was first seen. A start that brings a service up
with nothing wrong removes its line. The file says what the launcher last saw,
so check the container as well (`noo stack status`): a missing file does not
prove that everything has its GPU. GPU tier services that are not started while
the card is lost are not in it.

`noo-hostd` on the controller has an operation, `gpu-recover`, that puts the
recorded `nvidia-exporter` and `ollama-embed` back on the GPU without a whole
start. The gateway asks for it by itself once the card answers
([below](#how-the-gateway-moves-them-back)). To ask now:

```sh
noo stack gpu-recover
```

It asks at once: unlike the gateway, it does not wait for a chat or an embed
that the embedder is answering. It waits for the end, prints what became of each
service, and exits 0 only when nothing is left without the GPU (or nothing was
recorded). When `noo-hostd` does not run, or is older than the operation, it says
so and asks for nothing. When a recovery is running already, it follows that one.
Ctrl-C stops the wait, not the recovery. A wait that ends without an answer
removes a command that `noo-hostd` has not taken, and otherwise names the result
file. The `GPU recovery` row of `noo cluster verify --controller` shows how the
recorded services stand. Without `noo`, write the command file yourself, from the
install directory:

```sh
f=.noo-host-spool/gpu-recover-$(date +%s)
echo '{"op":"gpu-recover","service":"stack"}' > $f.tmp && mv $f.tmp $f.cmd.json
until grep -Eqs '"status": *"(done|failed)"' $f.result.json; do sleep 5; done
cat $f.result.json
```

It asks the card first and changes nothing while the card does not answer. The
exporter goes first; if its restart fails, the embedder is not touched. An
exporter that was `busy` or `skipped` does not hold the embedder back.
`recovered` means that the container was running and was made for the GPU at that
moment; it is not a health check.
The embedder is away while its container is replaced; `down_s` in the result
says for how long, at most. If it does not start with the GPU, it is started on
CPU again and stays recorded as `lost`. When Docker does not answer, nothing
more is changed and the result is `failed`.

Other services in the file are reported and left alone, and so is an embedder
that `NOO_COMPOSE_GPU=0` under `compose_env:` keeps on CPU. What you stopped
stays stopped: nothing is started while the stack is down (`noo stack stop`),
nor an embedder that has no container (`noo stack stop ollama-embed`) or was
ended by `docker stop`. A `nvidia-exporter` without a container is started,
because a start without the GPU leaves it out in the same way. There is one
exception, an embedder you stop while a move of it is unresolved: see below.
While another
start, restart, rebuild or recovery is running the answer is `busy`; ask again
later.

A move of the embedder is unresolved when `noo-hostd` stopped in the middle of
it, when Docker did not say how it ended, or when the embedder would start
neither way. `noo-hostd` ends it at its next start and then tries every 5
minutes; the next `gpu-recover` does so too. The embedder then runs again, on
CPU if need be, and a result left at `running` becomes `failed`. This cannot
tell an embedder the move took down from one you stopped since: for up to 24
hours, a stopped embedder is started again on CPU. The move is dropped instead
when it began more than 24 hours ago, when the stack is down, or when the
embedder is no longer a service of the stack.

#### How the gateway moves them back

The controller's node reports its card in every heartbeat, and each heartbeat
makes the gateway look. It asks for a `gpu-recover` when all of this holds:

- `nvidia-exporter` or `ollama-embed` is recorded as without the GPU;
- the last 4 heartbeats all reported a card that answers and is not lent,
  yielded or being drained;
- no `gpu-recover` is queued or running, and no move is unresolved;
- for the embedder: another embed target answers for every embedding space, or
  the embedder has had no embed request from the gateway for 60 seconds. It also
  waits while the embedder's container, or an `ollama` on the controller's node,
  is answering a chat the gateway sent. The gateway waits however long that
  takes. When the wait begins before `noo-hostd` picked the request up, the
  request is taken back. It is also taken back when `noo-hostd` stops reporting,
  as it does during a long operation such as a backup, and made again after.

To find out whether another target answers, the gateway sends it a short text,
again at each look while it waits; that can load the embedding model there.

Some work can still fail during the move:

- work that reaches the embedder without the gateway, which is not seen: embeds
  that another service sends to it directly, and chats sent by a harness on a
  node;
- a chat or an embed that begins after `noo-hostd` picked the request up.
  `noo-hostd` does not look at chats, and until the embedder restarts there can
  be 2 seconds until the request is picked up, up to a minute for the check of
  the card and up to 5 minutes for the restart of `nvidia-exporter`.

After a try that ends `fell_back` or `failed` it waits 1 minute, then 5; after
3 such tries in a row it stops and sends an alert. It starts again when the card
is lost once more, a service is newly recorded, or the host restarts. Six such
tries in 24 hours also stop it, and a new loss does not lift that: it starts
again when the first of them is a day old, or the host restarts. An answer that
changed nothing is not a try: after `busy` it asks again in 1, 5 and then every
15 minutes, after `still_lost` in 15, 30 and then every 60. The tries are read
from the results in `.noo-host-spool`, and the time of the last loss is kept in
Redis, so a gateway restart does not begin the count again. When the spool
itself cannot be read, it does not ask, and the gateway's log says why
(`gpu_recover_spool_unreadable`). A single file that is not read
([which files it reads](backup-restore-secrets.md#is-not-read-with-a-file-of-the-spool))
is named in the log with the reason (`gpu_recover_file_not_read`) and left out,
and the recovery goes on with the results that are read. When that file is the
answer to a request of the gateway's own, the request counts as a try that did
not work, so the limits above hold; this count alone is kept in memory and
begins again when the gateway restarts.

After a move it asks the embedder for an embedding and alerts when none comes
within 5 minutes. When a move has not ended after 10 minutes, or left the
embedder down, it alerts that the embedder may not be running. That alert stays
until a result says where the embedder runs or it embeds, also when `noo-hostd`
no longer tries: after 24 hours it drops a move without looking. An embedder that
`NOO_COMPOSE_GPU=0` keeps on CPU is left there, and one alert says so. Other
recorded services stay in the alert, for a person.

You get a message when services run without the GPU, when they are back (with the
time the embedder was down), when the card has been back for 4 hours and the
gateway still waits, and when moving them back did not work: see
[Monitoring](../monitoring.md#alert-rules). The numbers are settings:
[`gpu_recovery`](../../reference/config.md#gpu_recovery--moving-gpu-services-back-gateway).

#### Choosing CPU or GPU yourself

To run the embedder without the GPU on purpose, start with `NOO_COMPOSE_GPU=0`
in the environment (`NOO_COMPOSE_GPU=0 noo stack start`). The embedder is then
not recorded: it is your choice, not a fault. The setting concerns the embedder
only: `nvidia-exporter` still runs, unless the card is lost, and then it is left
out and recorded as `lost`. The next `noo stack start` without the setting uses
the GPU again.

The embedder gets the GPU only when the launcher finds a card that answers.
`nvidia-smi` is looked for on `PATH`, then in `/usr/lib/wsl/lib`, `/usr/bin`,
`/usr/local/bin` and `/opt/nvidia/bin`. When it is in none of them although
Docker has the NVIDIA runtime, the launcher says that the embedder runs on CPU;
`NOO_COMPOSE_GPU=1 noo stack start` uses the GPU without asking, for that one
start: the next start without it decides from the card again. To keep it, put
`NOO_COMPOSE_GPU: 1` under `compose_env:` in `noomesh.yaml`, which
`noo stack start`, `restart` and `rebuild` all read before they look for the
card. If `nvidia-smi` is somewhere else, name the place in
`NOO_NVIDIA_SMI_PATHS`, also under `compose_env:`
([environment reference](../../reference/env.md)). A
`docker-compose.override.yml` that gives `ollama-embed` only `runtime: nvidia`
is not enough: the base file sets `NVIDIA_VISIBLE_DEVICES=void`, so set
`NOO_COMPOSE_GPU` as above, or `NVIDIA_VISIBLE_DEVICES=all` in the override.

A launcher that stops on a command that failed ends with
one line, `ERROR: the launcher stopped (exit N) at …`, naming the script line
and the command.

A GPU fault at container start (the CDI error `error getting device handle
for index '0': Unknown Error`, an `nvidia-container-cli` or NVML error) holds
only the services that need the GPU. The launcher names each one ("… is
held: the GPU did not answer when it started"), starts everything else (the
gateway, the database, monitoring, the embed doors) and exits 75. A roll
(`noo upgrade --stack`, `--all`) goes on after such a start, as it does when the
driver lost the card: the image pin is set, the nodes follow, and instead of a
clean success it warns "stack now on <tag>, without the GPU" with each service
and the reason, again at the end of the run (`--json`: a line with
`gpu_degraded`; `--quiet`: that one warning on stderr, beside what the launcher
itself writes there). When the launcher's record cannot
be read, it warns that it cannot tell which services run without the GPU. After
the node table it names each node of the roll whose own driver lost the GPU, as
that node's heartbeat says, or said before the roll (`--json`: a line with
`gpu_lost_nodes`); this does not change the exit code. The roll's other checks
still apply. Any other service that stays down stops the roll. An add-on that
this start refused is stopped and named also when the launcher exits 75. `noo onboard` from released images goes on in the same way.
When the driver cannot read its card, onboarding goes on without it and keeps the
hardware tier it saved before (Tier 3 on a new box). After the reboot
`noo stack start` puts the embedder and the exporter back on the GPU; only a full
`noo onboard` sets the tier, the GPU model and the VRAM, and offers models for
them. The CPU
embedder (profile `embed-cpu`, when enabled) takes the embeddings
meanwhile; the gateway already treats it as a peer endpoint.

### If Docker does not answer for one container

A container whose process survives SIGKILL can leave Docker unable to remove
it, and every Docker call that names that container (`docker inspect`
included) then never returns. As its first step, before anything inspects,
stops or removes a container, `noo stack start` and `noo stack restart` ask
Docker about every container of the project with a bound (10 s, then once
more with 30 s; `NOO_DOCKER_PROBE_SECS`, `NOO_DOCKER_REPROBE_SECS`), six at a
time. A container that does not answer either time is named once, with what
stops working without it; the likely cause is a process that did not exit,
and only a reboot of the host removes it. If Docker will not even list the
containers, nothing is started and the launcher exits 1. A whole start,
`noo stack restart --force` and a rebuild that starts the stack also ask
`docker info` for the NVIDIA runtime. With no answer within the longer bound the
launcher says so and asks once more with three times that bound (90 s by
default); with no answer then either it exits 1 with every container as it was.

From then on no call the launcher makes names that container: the snapshot,
the re-own steps, the removals of retired or switched-off services and the
Created guard skip it. Compose is also not asked to touch the services linked
to it: the door whose network namespace it joins, a service that joins its
namespace, and a service compose restarts together with it (read from the
rendered compose config, never from a list). The rest is started in stages: the
data stores and the bus (postgres, redis, nats), a bounded wait for them to be
healthy or running, then the other services layer by layer in dependency order
with the same wait. A stage that is not ready in time is said and the start
goes on. A container of this start left in `Created` is started by name
afterwards; leftovers of other projects, out-of-profile services and services
scaled to 0 are not started. The launcher exits 75 once the rest is up
(`noo upgrade --stack` reports "stack up except <service>"), and 1 only when a
service that was not held did not come up. If a held container is the gateway
or the database, the launcher says in so many words that the controller is not
up. A named start or restart of a held service, of a service linked to it or of
one that needs it, does nothing for that service and exits 75.

`noo cluster verify --controller` keeps the hold visible in its
`GPU services` row. A GPU driver fault clears with a reboot of the host;
then `noo stack start` starts the held services.

## For agents

- **Changing a host's packages is the person's.** Holding, unholding,
  upgrading and rebooting all take `sudo` on that node, and a platform
  update moves one node at a time on purpose (canary first, controller
  last, a day between). Never run `apt upgrade`, `apt-mark` or a reboot on
  a node yourself, and never on a remote node.
- **Onboard's Docker holds:** `noo onboard` holds only the Docker packages
  it installed (recorded in `/etc/noo/onboard-docker-holds`); `noo offboard`
  releases exactly those. A Docker update is the person's: the five commands
  under "Taking a Docker security update", on their node.
- **Read, and report:** `noo --json cluster verify <node>` carries the
  rows this runbook relies on: `next boot`, `gpu driver`,
  `boot partition`, `holds` and `tailnet control`. Before a person reboots
  the controller, these are the pre-reboot check; report any that is not
  OK. A `boot partition` FAIL's remedy is ordered (pin a known-good entry
  first): pass it on whole.
- **A GPU the driver has lost** does not stop a start: `ollama-embed`
  (standalone profile) runs on CPU, `nvidia-exporter` is left out, the launcher
  exits 0 and `.noo-gpu-degraded` in the install directory lists them as
  `lost`. Check the container too: the file is what the last launcher run saw.
  The reboot is the person's; after it, `noo stack start` puts the embedder
  back on the GPU.
- **`noo stack gpu-recover`** (controller only) does that for the recorded
  `nvidia-exporter` and `ollama-embed` alone, once the card answers. The
  gateway does it by itself (next item); this asks now. `--json`
  gives `outcome`, `complete` (true: exit 0), `services`, `summary`, `warnings`
  and `next`. It asks `noo-hostd` for the operation `gpu-recover` with a command
  file in `.noo-host-spool` (above; it takes no `args`). The final
  `<name>.result.json` has `status` `done` or `failed` and
  `gpu_recover`: `outcome`, `card` (`ok`, `busy`, `lost`, `none`), `reason`,
  and `services`, each with `service`, `outcome`, `reason` and, for an
  embedder whose container was replaced, `down_s`. Outcomes:
  `recovered`, `still_lost`, `skipped`, `busy`, `fell_back` (on CPU again),
  `failed`; the whole can also be `nothing_to_recover`. `ok` is false for
  `busy`, `fell_back` and `failed`. An `ollama-embed` that is `failed` may not
  be running: check it. `recovered` is no health check. In
  `hostd.heartbeat.json`, `gpu_degraded` is the record, and
  `gpu_recover_pending` (`service`, `since` in unix seconds, 0 when unknown) is
  a move of the embedder that is going on or unresolved; it is absent when there
  is none. `noo-hostd` retries an unresolved move every 5 minutes.
- **The gateway asks for `gpu-recover` itself** once the card answers, so do not
  queue one while it does. `GET /api/mesh/operations` has its last decision in
  `gpu_recovery`: `state` (`none`, `waiting`, `running`, `gave_up`, `off` for
  `NOO_COMPOSE_GPU=0`, `not_recoverable` when only other services are recorded,
  `unknown` with `why: helper_not_reporting` when `noo-hostd` is not reporting,
  and then only `checked_at` beside them), `why` when it waits
  (`counting_readings`, `card_lost`, `card_not_measured`, `card_lent_or_yielded`,
  `no_card_report`, `chat_open`, `embeds_in_use`, `no_other_embed_target`,
  `waiting_to_retry` with `retry_at`, `unfinished_move` with
  `move_unresolved_since`, `left_alone`, `spool_unreadable`, `not_queued` with the cause in
  `why_detail`: see verify's `host spool` row),
  `waiting_since` (since when the card is back and something else is in the way),
  `services`, `good_readings` in a row of `good_readings_needed`, `failed_tries`
  of `max_tries` and `failed_tries_24h` of `max_tries_24h` (both `null` when this
  look did not read the results), `embedder_answers` (`null` when it was not
  asked: only after a move, or while an alert about it is open), the `last` result
  and `checked_at` (unix seconds of the look). It is `null` until the
  first look after a gateway start. On `gave_up`, read `last` and
  report it; on `unfinished_move`, check that `ollama-embed` runs.
  `card_not_measured` on a host whose launcher sees the card means the node agent
  cannot find `nvidia-smi` when the node's `gpu_contention` has `unmeasured`
  `no-nvidia` (`probe-timeout` there: it did not answer in time); where each
  component looks is under `NOO_NVIDIA_SMI_PATHS` in the
  [environment reference](../../reference/env.md).
- **A GPU that did not answer at start** holds only the GPU services: the
  launcher exits 75 and verify's `GPU services` row stays FAIL. A roll goes on
  with a warning and exits 0; read `gpu_degraded` in its `--json` lines
  (`services` with `service` and `reason`, `unknown` with why the services are
  not all known, else null, `warnings`, `next`). A host reboot
  (the person's) clears a driver fault. After it, `noo stack start`, or
  `noo stack gpu-recover` for the recorded services alone.
- **verify's `GPU recovery` row** is what the gateway reports about the recorded
  services: WARN while one waits, is being moved, cannot be moved or is kept on
  CPU by `NOO_COMPOSE_GPU=0`, with the `why` above in words, FAIL when the tries
  are used up or a move of the embedder has no known end (10 minutes, or the
  embedder failed). For "the card did not answer when it was measured"
  (`card_not_measured`), check where the node agent looks for `nvidia-smi`:
  `NOO_NVIDIA_SMI_PATHS` in the
  [environment reference](../../reference/env.md). It also warns
  when the gateway knows of no service and the launcher's record names one.
  "cannot tell" means that the gateway does not report it, or has not looked for
  7 minutes, while the record names a service; it is not an OK. With
  no report and nothing recorded there is no row.
- **The tailnet bind:** with `NOO_BIND_MODE=tailnet`, `noo doctor exposure`
  must not report `boot_safe: false` (`null` means the sysctl was not read);
  on `false`, its one-line sysctl fix is the person's to apply.
