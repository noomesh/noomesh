// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package hostd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Runner executes a host command. It exists as an interface for one reason:
// every op in this daemon is "shell out and interpret the outcome", so a real
// test of the DISPATCH logic — validation, arg allowlists, result shape,
// health-check sequencing — must be able to observe the argv without a docker
// daemon present. The bash watcher had no such seam, which is why none of its
// dispatch logic was ever tested.
type Runner interface {
	// Run executes name+args in dir. It returns the process exit code and
	// its STDERR. Stdout is deliberately discarded: it is the op's payload
	// (image IDs, compose progress), it can be megabytes, and mixing it into
	// the captured stream is how a FAILING backup once reported the text
	// "secrets: loaded 121 values from secrets/env.sops" as its error.
	Run(ctx context.Context, dir string, extraEnv []string, name string, args ...string) (rc int, stderr string)

	// Capture is Run's mirror for the commands whose ANSWER matters rather
	// than their exit status — df, docker images -q, the health probe. It
	// belongs on the interface for the same reason Run does, and learning
	// that the hard way is why it is here: while this package was being
	// written the reclaim ladder called a package-level exec helper instead,
	// so `go test` ran a real `docker image prune -f` against the developer's
	// own daemon. A seam with a hole in it is not a seam.
	Capture(ctx context.Context, dir string, name string, args ...string) (rc int, stdout string)
}

// ExecRunner is the production Runner.
type ExecRunner struct{}

func (ExecRunner) Run(ctx context.Context, dir string, extraEnv []string, name string, args ...string) (int, string) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = dir
	if len(extraEnv) > 0 {
		cmd.Env = append(os.Environ(), extraEnv...)
	}
	var errBuf bytes.Buffer
	cmd.Stdout = io.Discard
	cmd.Stderr = &errBuf
	// A deadline kills the shell, but a child it started (a bounded docker
	// call) can still hold the stderr pipe: WaitDelay closes the pipe so Run
	// returns. (No process group: Setpgid changes the error Go reports for a
	// missing working directory, which TestAMissingWorkingDirIsReportedNotSilent
	// pins; each child carries its own bound instead.)
	cmd.WaitDelay = 5 * time.Second
	err := cmd.Run()
	stderr := strings.TrimSpace(errBuf.String())
	if err != nil && stderr == "" {
		// Not started at all (binary or dir missing): without this the
		// result says rc=127 and nothing about why.
		stderr = err.Error()
	}
	return exitCode(err), stderr
}

func (ExecRunner) Capture(ctx context.Context, dir string, name string, args ...string) (int, string) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = dir
	var outBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = io.Discard
	// A child the command left behind may hold the pipe: it is given up after
	// this long, at the deadline as well as after a normal end.
	cmd.WaitDelay = 5 * time.Second
	err := pipeAbandoned(name, cmd.Run())
	return exitCode(err), strings.TrimSpace(outBuf.String())
}

// RunGroup is Run with the command in a process group of its own. When ctx
// ends, the whole group is told to stop, and killed after a grace period: what
// the command started does not outlive it (a child that made its own session
// does). The group is not touched when the command ends by itself.
func (ExecRunner) RunGroup(ctx context.Context, dir string, extraEnv []string, name string, args ...string) (int, string) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), extraEnv...)
	var errBuf bytes.Buffer
	cmd.Stdout = io.Discard
	cmd.Stderr = &errBuf
	ownGroup(cmd)
	cmd.Cancel = func() error { return signalGroup(cmd, false) }
	cmd.WaitDelay = groupGrace
	err := cmd.Run()
	if ctx.Err() != nil && cmd.Process != nil {
		// Run returned when everything that writes to our stderr was gone, or
		// after the grace period. What is left goes now.
		_ = signalGroup(cmd, true)
	} else {
		err = pipeAbandoned(name, err)
	}
	stderr := strings.TrimSpace(errBuf.String())
	if err != nil && stderr == "" {
		stderr = err.Error()
	}
	return exitCode(err), stderr
}

// groupGrace is how long a process group has between "stop" and "kill". A
// variable so that a test need not wait it out.
var groupGrace = 10 * time.Second

// pipeAbandoned turns "it succeeded, but a child kept its pipe open" into
// success, and says so: the output is what had arrived.
func pipeAbandoned(name string, err error) error {
	if errors.Is(err, exec.ErrWaitDelay) {
		fmt.Fprintf(os.Stderr, "%s ended, but a process it started kept its output open; not waited for\n", name)
		return nil
	}
	return err
}

// exitCode normalises the several ways os/exec reports failure into the single
// integer the Result schema carries.
//
// A command that could not be STARTED (binary missing, dir gone) has no exit
// code at all; it must not report 0, because 0 is the value every caller reads
// as success. 127 is the shell's own convention for "command not found", which
// keeps the number meaningful to an operator reading a result file.
func exitCode(err error) int {
	if err == nil {
		return 0
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		if code := ee.ExitCode(); code >= 0 {
			return code
		}
		return 1 // killed by signal
	}
	return 127
}

// startStreaming starts a long-lived child and hands back its stdout and
// a wait function. The follower op (journal_follow.go) reads a child that
// never exits on purpose, which neither Run nor Capture can express; it is
// here, with the rest of the exec seam, and overridable there via a
// package var so the hostd tests never start a real journalctl.
func startStreaming(ctx context.Context, name string, args ...string) (io.ReadCloser, func() error, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stderr = io.Discard
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, nil, err
	}
	return out, cmd.Wait, nil
}

// withSecrets wraps a command so it runs with the decrypted environment.
//
// This is the one place bash survives the port, and it is a considered
// boundary rather than an unfinished edge. scripts/lib-secrets.sh is the
// single implementation of "load the authoritative SOPS+age store", shared
// with every launcher script. Reimplementing age keyring discovery and SOPS
// decryption in Go would create a SECOND implementation of the mechanism whose
// entire value is being the only one — and secrets/env.sops is authoritative
// precisely because nothing else gets to have an opinion about it.
//
// The subshell matters. Secrets exist for the lifetime of this one command and
// are never absorbed into the long-lived daemon's environment, and they are
// re-read per run, so rotating a passphrase takes effect without a restart.
// Both properties were bug fixes in the bash version: a scheduled backup once
// wrote UNENCRYPTED for weeks because the watcher had started before the
// passphrase existed, while manual runs — where the operator had sourced the
// env — looked fine.
func withSecrets(root string, name string, args ...string) (string, []string) {
	return secretsScript(root, "", name, args...)
}

// withComposeSecrets is withSecrets for a compose render that PUBLISHES
// ports (`up`, i515a). It also resolves the cluster-plane bind the way every
// launcher does (scripts/lib-bind-addr.sh resolve_bind_addr), BEFORE the
// secret files are written. Without it NOO_BIND_ADDR was unset here (the
// launcher derives it per start and never writes it to .env), so a spooled
// `recreate gateway` on a tailnet-mode controller republished the gateway,
// NATS, the node agent or an exporter on 0.0.0.0, and with the compose
// default now 127.0.0.1 it would drop the service off the tailnet instead.
// An unset NOO_BIND_MODE refuses, as the launcher does.
func withComposeSecrets(root string, name string, args ...string) (string, []string) {
	bind := fmt.Sprintf(
		`if ! . %s 2>/dev/null; then
  echo "could not load scripts/lib-bind-addr.sh — refusing to render compose without the cluster-plane bind" >&2
  exit 1
fi
if ! resolve_bind_addr >/dev/null; then
  echo "the cluster-plane bind could not be resolved (reason above) — refusing rather than publish on the wrong interface" >&2
  exit 1
fi
`,
		shellQuote(filepath.Join(root, "scripts", "lib-bind-addr.sh")),
	)
	return secretsScript(root, bind, name, args...)
}

// secretsScript is the bash both wrappers run: an optional prelude, then the
// secrets, the config, and the command.
func secretsScript(root string, prelude string, name string, args ...string) (string, []string) {
	quoted := make([]string, 0, len(args)+1)
	for _, a := range append([]string{name}, args...) {
		quoted = append(quoted, shellQuote(a))
	}
	// lib-config.sh is loaded ALONGSIDE the secrets: compose renders
	// interpolate deployment vars — NOO_IMAGE_PREFIX/NOO_IMAGE_TAG above all —
	// from noomesh.yaml `compose_env:`, exactly as every launcher does.
	// Without it a spooled `recreate gateway` rendered
	// `pai-assistant/gateway:latest` and would have silently deployed a
	// day-old LOCAL build over the pinned GHCR release. Config
	// load is best-effort (a worker may have no noomesh.yaml); secrets
	// remain load-bearing.
	//
	// load_secrets also writes the compose `file:` secrets to a tmpfs directory
	// (lib-secrets.sh write_secret_files) and exports NOO_SECRET_RUNDIR for the
	// compose process it execs. Its stderr is NOT discarded: a refusal (the
	// directory is not tmpfs, the chown container could not run) explains itself
	// there, and the spool result is where the gateway and the operator read it.
	script := prelude + fmt.Sprintf(
		`. %s 2>/dev/null || true
if ! load_secrets >/dev/null; then
  echo "could not load secrets or write the secret files — cannot read the authoritative store (reason above)" >&2
  exit 1
fi
. %s 2>/dev/null && load_config >/dev/null 2>&1 || true
exec %s`,
		shellQuote(filepath.Join(root, "scripts", "lib-secrets.sh")),
		shellQuote(filepath.Join(root, "scripts", "lib-config.sh")),
		strings.Join(quoted, " "),
	)
	return "bash", []string{"-c", script}
}

// shellQuote renders s as a single-quoted shell word.
//
// Only used for paths and binaries this daemon itself resolved — never for
// spool input, which reaches argv directly through exec (no shell) after
// passing the allowlists in ops.go. Belt and braces: if a future op does route
// caller data through here, it stays one word.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
