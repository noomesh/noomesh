# Add a node

Covers: putting a second machine to work for your cluster, from the controller's token to a node that `noo cluster verify` passes.

Does not cover: the controller's own install ([install.md](install.md)), kiosk displays (a display is a seat, never a node: [kiosk.md](kiosk.md)), or removing a node ([start-over.md](start-over.md)).

## For people

On the **controller**, mint a one-time token for the new node:

```sh
noo cluster bootstrap-token create --node <node>
```

It prints two steps for the new machine: install `noo` (skip it if `noo --version` already works there), then a `noo enroll noo1.…` line. Run both on the **new machine** as your own user; enroll asks for your sudo password (a person types it, unless that machine has passwordless sudo).

Back on the **controller**, hand the node its configuration and wait until it has applied it (this can take up to half an hour the first time):

```sh
noo cluster provision <node> --wait
noo cluster verify <node>
```

The node is ready when `verify` shows no FAIL. Each row that fails names the command that fixes it.

If the node's data root is on a disk that is mounted at boot (an `/etc/fstab` entry or a systemd mount unit) and that disk is not mounted when you enroll, enroll stops at its preflight, before the token is spent, with `FAIL <data root> is under the mount <mount> ... which is not mounted` and creates nothing: a directory made now would be hidden by the mount later and fill the system disk. Mount the disk (`sudo mount <mount>`, check `findmnt <mount>`) and run the same enroll line again. See [data-root-recovery.md](../operating/runbooks/data-root-recovery.md).

The tailnet is the default path: every machine keeps a name that does not change. Without a tailnet (the advanced path), nodes reach the controller by its local network address and keep it. If your router later gives the controller a new address, after a power cut say, every node loses it and must be enrolled again. Reserve the controller's address in your router (a DHCP reservation) first. `noo cluster verify` shows this as the `controller address` row, and the join command warns when it applies.

## For agents

- **Mint** on the controller: `noo cluster bootstrap-token create --node <node>`.
  - Options: `[--ttl <1h|30m|24h|secs>] [--cidr <cidr>] [--role <role>]`,
    `[--with-tailscale|--no-tailscale]`.
  - The token is single-use and bound to `<node>`.
  - It prints two steps for the node: install `noo` (skip it if `noo --version`
    works), then the enrollment line (`noo enroll noo1.…`).
  - The line holds a single-use token: don't paste it into chats, issues or
    logs. It is spent on first use, and an unused one expires (`--ttl`).
    If the line leaks or the machine never enrolls:
    `noo cluster bootstrap-token revoke <id>` (the id mint printed).
- **Refusals at mint:**
  - `node_name` must be ≤ 64 characters of `[a-zA-Z0-9._-]`;
  - `localhost` and `node-agent` are refused (every node certificate carries
    them);
  - a name another machine already holds is refused at redemption, before the
    token is spent.
- **Enroll** on the node: `noo enroll <noo1.blob>`, the exact line mint printed.
  There is no `noo enroll <controller-url>` form.
  - Without Tailscale: `--skip-tailscale` (the advanced path:
    [without-a-tailnet.md](without-a-tailnet.md)).
  - Run it on the node AS ITS OWN USER, not under sudo. It calls `sudo` itself,
    several times (`tailscale up`, reading the root-owned PKI anchor, host prep),
    and a person types the password unless that machine has passwordless sudo.
    Never wrap it in sudo yourself.
  - Enroll refuses when a boot-time mount (fstab, or an enabled systemd mount
    unit) covers the data root and is not mounted: a preflight `FAIL <data
    root> is under the mount <mount> ... which is not mounted`, before the
    token is spent (host prep refuses the same way, `FATAL: ...`, exit 1, and
    creates nothing). Mounting is the person's; once `findmnt <mount>` shows
    it, re-run the same enroll line (after a `FATAL` the token is spent: mint
    a fresh one). A `cannot read ...` warn or note means prep could not check
    and went on.
- **Provision** on the controller: `noo cluster provision <node> --wait [<secs>]`.
  It stages the node's signed bundle, waits for the node's first heartbeat, then
  waits until it has applied its bundle (up to 1800 s by default). Run it in the
  background, pass a smaller number, or poll `noo --json cluster verify <node>`.
  Each wait asks the controller every 3 seconds (the enrollment, the node's
  fetch, its apply report) and ends on the first answer, within its own limit
  (the apply wait is 10 minutes). After the enrollment lands it pauses a fixed
  20 seconds for the node's host prep, which reports nothing the controller can
  read; a person watching a terminal sees one live line, and a log sees one
  "still waiting" line a minute.
- **Check (the one "done" test):** `noo --json cluster verify <node> --wait`.
  Exit 0 means done; exit 1 means run each failing row's remedy.
  - Any `"verdict": "fail"` row is a blocker; its `remedy` is the command to run.
  - For a new node, the rows that matter first are `agent address`,
    `agent certificate` and `harness egress`.
- **Without a tailnet** (the advanced path; the tailnet is the default), nodes
  keep the controller URL they enrolled with and are never told a new one.
  The `controller address` row WARNs on a local IP and FAILs once this machine
  no longer holds it: every node enrolled with it is stranded, and nothing
  from the controller reaches them. Report it with the row's remedy; never
  edit a node's `/etc/noo/controller-url` yourself.
- **Without a tailnet,** behind a proxy or Docker Desktop, the node's
  certificate can miss the address the controller dials (`agent certificate`
  FAIL). Fix it with `noo security pki push-nodes <node> --prove` when the row
  offers it: the controller first proves the node holds its key at that
  address, then issues the certificate. A plain `push-nodes <node>` mints only
  an address the node already had (its enrollment, tailnet or current
  certificate address), so it refuses a new one. When the row gives no remedy,
  the address is another node's: stop and report.
  On 0.6.29 (no `--prove`), the fix is the plain `push-nodes <node>`, and a roll
  (`noo upgrade --nodes` or `--all`) re-issues such a node's certificate for
  its enrollment address alone, so the `agent certificate` row FAILs again,
  with `tls: bad certificate` in the agent log: run it again after each roll.
  From 0.6.30 a roll keeps the address the controller reaches the node at
  (i1074); one it no longer reaches is dropped on the next roll.
