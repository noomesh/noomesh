# Kiosk displays: set up, enroll as a seat, keep current

A kiosk is a screen with no keyboard that shows the dashboard's `/kiosk.html`
from the controller: a Linux box running `cage` + Chromium under systemd, a
local proxy that holds the display's short-lived credential, and a watchdog.
`noo kiosk setup` installs that on the box. Enrolling the box as a **seat**
then lets the controller keep its `noo` CLI and kiosk scripts current, so
`noo upgrade --all` reaches the display as well as the nodes.

A seat is **not a node**. It never runs workloads, never appears in
`noo cluster status`, and can never obtain anything a node holds: no fleet
secret, no NATS bus credential, no backend door certificate, no node-agent
control API, no harness. Its one credential is a birth key it generates for
itself, which proves it is the seat it enrolled as and nothing more.

## For people

### 1. Set up the display

On the display box, as the account that runs `noo` (the controller's
`noo kiosk invite <display-name>` prints the tailnet steps first):

```bash
noo kiosk setup --mode dedicated --url https://<controller>.<tailnet>.ts.net
noo kiosk status
```

`--mode dedicated` hands the box to the display (tty1, no desktop login);
`--mode shared` leaves a laptop usable and puts the display on its own VT.

A dedicated display comes up by itself after a reboot or a power cut. Its
unit takes over from the boot splash the way a desktop login screen does,
and starts whether the box boots to the desktop or to a console. Setup turns
off the desktop login (gdm3, lightdm, sddm) by its real name, and
`noo kiosk teardown` turns that same one back on.

A seat enrolled before 0.6.30 keeps its older unit, which waits on the boot
splash and can leave the display black after a reboot. Its own sync cannot
replace a root-owned unit. After upgrading to 0.6.30, `noo cluster verify`
shows a `kiosk unit` warning for each such seat with the one command to run
once on that seat, for example
`sudo /home/alex/.local/libexec/noo-seat/noo kiosk seat-sync --migrate`.

If the display is still not up, `noo kiosk status` says why. A start that is
waiting on another unit shows as
`inactive: a start job is queued behind <unit>`, and `systemctl list-jobs`
lists the queue.

### 2. Enroll it as a seat

On the **controller**, mint a one-time seat token:

```bash
noo kiosk seat-token lobby
```

It prints one line, `noo kiosk enroll noo-seat1.<blob>`. The blob carries the
controller URL (see below), the single-use token (default lifetime one hour, `--ttl` to
change it, at most 24h), the cluster CA fingerprint and the fleet signing
public key. A seat token cannot enroll a node, and a node's enrollment paste
cannot enroll a seat: `noo enroll` refuses a `noo-seat1.` blob and
`noo kiosk enroll` refuses a `noo1.` one.

The controller URL in the paste is the controller's HTTPS front door, the
`tailscale serve` address `noo` prints as "Dashboard"
(`https://<controller>.<tailnet>.ts.net`), whenever that front door serves the
gateway. That is often the only address a display can reach: the gateway's own
port 8080 may be closed to it. Only when there is no front door does the paste
carry `services.gateway_url`. To pick the address yourself, run
`noo kiosk seat-token lobby --controller https://<address>`. The command prints
which address it used and why.

On the **display box**, as the same account that ran `noo kiosk setup` (not
root), paste it:

```bash
noo kiosk enroll noo-seat1.<blob>
```

This:

1. fetches the cluster CA and checks it against the fingerprint in the paste;
2. generates the seat's birth key pair (RSA-4096);
3. redeems the token at the controller (it burns on first use);
4. asks for `sudo` **once**, printing the exact script first, to install:
   - `/etc/noo-seat/` (root): `birth.key` (0640, group = the seat user's, so
     the sync can sign), `birth.crt`, `ca.crt`, `signing.pub`, `seat.json`
     (seat name, controller URL, the seat user and home). The trust anchors
     stay root-owned;
   - the seat user's own tree, made as that user: `~/.local/libexec/noo-seat/noo`
     (the copy the timer runs), `~/.local/libexec/noo-seat/kiosk/` and
     `~/.local/state/noo-seat/`;
   - `/usr/local/bin/noo-kiosk-{launch,cdp,serve}` as symlinks into that tree
     (the kiosk units keep their `ExecStart` paths);
   - `noo-seat-sync.service` (`User=` the seat user) and `noo-seat-sync.timer`,
     enabled now;
   - a polkit rule letting the seat user restart exactly `kiosk.service`,
     `kiosk-serve.service` and `kiosk-watchdog.{service,timer}`.

The seat sync does not run as root. The watchdog timer, every minute, does. The kiosk display unit stays a system unit
(it needs `PAMName`, a VT and `Conflicts=getty`, which a user unit cannot
have), and so does the root watchdog; their text and the watchdog script are
installed by `noo kiosk setup` and are not rewritten by the sync.

Nothing after this step needs `sudo`. Add `--controller <url>` when the seat
reaches the controller at a different address from the one in the paste.
`--dry-run` prints the root script without redeeming the token.

The seat trusts the platform's public root certificates and also the pinned
cluster CA. It can therefore use either the front door, which has a public
ts.net certificate, or the gateway port, which has a cluster-CA certificate. A
certificate from any other private CA is refused. The CA fingerprint check in
step 1 is unchanged and still ties the paste to this controller. No seat call
needs a client certificate. Enrollment uses the single-use token, and every
later call carries a proof signed with the seat's birth key. A front door that
terminates TLS therefore has nothing to strip.

### 3. Keep it current

On the controller:

```bash
noo upgrade --all        # CLI, stack, nodes, then seats
noo upgrade --nodes      # nodes, then seats
noo upgrade --seats      # seats only
noo upgrade --nodes --no-seats
```

During a roll with nodes, the seats are staged once the stack stage and the
CLI asset upload are done and before the first node is staged, so a seat
applies on its own timer while the nodes roll; the Seats stage after the
nodes then waits for each seat and prints its verdict (`--no-seats` stages
nothing early and waits for nothing). The seats stage builds
one bundle per enrolled seat: the `noo` CLI for the seat's platform, the four
`noo-kiosk-*` scripts, the kiosk units rendered for that seat's user, mode
and VT, the signing public key, and the controller's console build. It is
signed with the fleet signing key, gzipped and encrypted to the seat's birth
certificate, as node bundles are. The gateway only ever holds ciphertext.
With no seat enrolled, nothing is staged and the stage prints one line.

Every seat's `noo-seat-sync.timer` runs once a minute. Each run sends a signed
heartbeat, then fetches the bundle (also signed), decrypts and verifies it,
and applies it. The applier writes only:

| path | written as |
|---|---|
| `~/.local/bin/noo` of the seat user | that user |
| `~/.local/libexec/noo-seat/noo` | that user |
| `~/.local/libexec/noo-seat/kiosk/noo-kiosk-{launch,cdp,serve}` | that user |

Every write is a temp file in the same directory, `fsync`, then `rename`, so a
failure leaves the old file in place; `~/.local/bin/noo` is never removed. If
it is found missing, the next tick restores it from the seat copy. Units, the
watchdog script and `signing.pub` are carried in the bundle and verified, but
not applied: they are root-owned and the sync is not root.

A failed apply shows in `noo cluster verify` as `seat bundle: apply failed:
<reason>` and is retried on the next tick.

**Seats enrolled before 0.6.10** still run a root timer and a root copy of
`noo`. The first rail update puts the new binary there, and it only reports
`seat layout` in verify, with the one command to run on that box:

```
sudo /usr/local/libexec/noo-seat/noo kiosk seat-sync --migrate   # --print shows the script
```

It says `running the root step (N lines; …)` and then its result lines; add
`--verbose` to see the whole script as it runs.

It moves the state and the copy into the user's tree, rewrites the sync unit
to `User=`, adds the symlinks and the polkit rule, and removes the root copy.
It is a command you run, not an automatic root tick, because that tick would
be a network-fed root process rewriting its own unit and policy.

**A held display.** A seat's sync restarts the display only when
`kiosk.service` is this release's unit and the display runs the scripts the
sync writes (`/opt/noo-seat/kiosk`). On an older unit or layout it leaves a
running display alone: the roll prints `display held on <seat>: run sudo …
kiosk seat-sync --migrate`, and verify shows a `display held` warning with
the same command until it is run.

When the sync does restart the display, it keeps the scripts it replaced as
`<name>.prev` until the display has stayed up for three seconds. If it does
not come up within 20 seconds, the sync puts back exactly those copies,
restarts it on them, and reports it: verify shows a `display rollback`
failure with the journal command. The next bundle tries again.

A bundle that names any other file, or a kind outside that list, is refused
whole, before anything is written. A node bundle is never accepted by a seat,
and a seat bundle is never accepted by a node, because the manifest headers
differ.

After applying, the seat restarts `kiosk-serve` when the proxy or its unit
changed. It restarts the display session when the launcher, the CDP helper or
the display unit changed. Otherwise it reloads the page only when the
controller's console build moved. Then it reports the outcome and sends a
second heartbeat. The install keeps a `BROWSER=` line that `noo kiosk setup`
wrote for a non-Chromium browser.

`noo upgrade` waits for every seat together, up to 10 minutes, and prints a
verify block per seat:

- **seat online**: heard from in the last 3 minutes;
- **seat cli**: the seat's `noo` is the controller's version, and the user's
  `~/.local/bin/noo` matches it;
- **kiosk-serve**: the local proxy is active;
- **display**: the console build on the screen is the controller's, and what
  the last apply did (`reloaded`, `restarted` or `unchanged`);
- **seat bundle**: the staged bundle applied with exit 0.

`noo cluster verify` shows the same rows in its **Seats** section.

A seat that is off during an upgrade picks up its bundle on the next boot.

### Troubleshooting

| symptom | check |
|---|---|
| `kiosk.service` "inactive: a start job is queued behind plymouth-quit-wait.service" | on the seat: `sudo plymouth quit` starts it now; the root step `sudo ~<seat user>/.local/libexec/noo-seat/noo kiosk seat-sync --migrate` (or re-running `noo kiosk setup`) installs this release's unit, which quits the splash itself |
| the roll says "the seat did not report: its sync may be stuck (a start job queued?)" | on the seat: `systemctl list-jobs`, `journalctl -u noo-seat-sync -n 30` |
| "never heard from since it enrolled" | on the seat: `systemctl status noo-seat-sync.timer`, `journalctl -u noo-seat-sync -n 30` |
| `decrypt failed` in the apply report | the seat's birth key changed (re-enrolled elsewhere?); mint a new token and run `noo kiosk enroll` again |
| `signature does not verify` | the seat's `signing.pub` is older than every key the controller still holds; re-enroll |
| `seat cli` warns that `~/.local/bin/noo` differs | the seat user runs `noo` from another path; put `~/.local/bin` first on `PATH` |
| `display` FAIL, console build behind | on the seat: `noo kiosk reload` |

Revoke an unused seat token from the controller with
`POST /api/cluster/seat-tokens/<id>/revoke` (the id is printed with the
token). Removing an enrolled seat and rotating a seat's key are not commands
yet; re-enrolling the same seat name replaces its birth certificate and drops
any bundle staged for the old one.

## For agents

- **A seat is not a node.** It never runs a workload and holds nothing a
  node holds; do not place on it, provision it or look for it in
  `noo cluster status`.
- **The display box is the person's.** `noo kiosk setup`, `noo kiosk enroll`
  (it asks for `sudo` once) and the `sudo … kiosk seat-sync --migrate` root
  step run at that box, by a person. From the controller you may mint a
  token when asked: `noo kiosk seat-token <name>` prints one
  `noo kiosk enroll noo-seat1.<blob>` line. The blob is a single-use
  credential (one hour by default, `--ttl` up to 24 hours): hand it to the
  person, never log it.
- **State:** `noo cluster verify` has a Seats section. In `--json`,
  `seats` is a list of `{"seat", "ok", "checks"}` (rows `seat online`,
  `seat cli`, `kiosk-serve`, `display`, `seat bundle`, …; each row's `id`
  and what clears it are in
  [reference/verify-rows.md](../reference/verify-rows.md)). `seats` is `[]`
  when no seat is enrolled and `null` when the gateway did not answer the
  list: `null` is unknown, not none.
- **A start that waits:** every restart of `kiosk.service` (setup,
  `noo kiosk set`, the seat's sync, `--migrate`, the watchdog) is
  `--no-block` with a 60 s bound. When the bound passes, the message is
  `kiosk.service did not start within 60 s: a start job is queued behind <unit>`.
  `noo kiosk status --json` carries `kiosk_job_queued` and
  `kiosk_job_blocked_by`. A dedicated unit never orders after
  `plymouth-quit-wait.service`, and it is `WantedBy=` both
  `graphical.target` and `multi-user.target`. Setup never changes the box's
  default target. A dedicated seat reports `kiosk_unit` in its heartbeat
  (`current`, `needs_migrate`, `shared`, `absent` or `unreadable`); verify's
  `kiosk unit` row warns on `needs_migrate` and its remedy is the person's
  one `sudo <seat user's home>/.local/libexec/noo-seat/noo kiosk seat-sync --migrate`.
  A seat whose `noo` does not report its kiosk unit yet shows the row as OK, "not reported".
- **Updates reach the displays:** `noo upgrade --seats` (and `--all`,
  `--nodes` unless `--no-seats`) stages a bundle every seat applies on its
  next sync tick (the timer runs once a minute), which may restart the
  display. Run it only when the person asked.
- **Paths a seat's own sync writes:** `~/.local/bin/noo`,
  `~/.local/libexec/noo-seat/noo` and its kiosk scripts, as the seat user;
  units, the watchdog and `signing.pub` are root-owned and change only by
  the person's `--migrate`.
