// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package hardware

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type fakeFileInfo struct{ mode os.FileMode }

func (f fakeFileInfo) Name() string       { return "nvidia-smi" }
func (f fakeFileInfo) Size() int64        { return 1 }
func (f fakeFileInfo) Mode() os.FileMode  { return f.mode }
func (f fakeFileInfo) ModTime() time.Time { return time.Time{} }
func (f fakeFileInfo) IsDir() bool        { return f.mode.IsDir() }
func (f fakeFileInfo) Sys() any           { return nil }

func TestResolveNvidiaSmi(t *testing.T) {
	notFound := func(string) (string, error) { return "", errors.New("not in PATH") }
	statNone := func(string) (os.FileInfo, error) { return nil, os.ErrNotExist }

	// PATH hit wins outright — no fallback probing.
	got := resolveNvidiaSmi(
		func(string) (string, error) { return "/usr/bin/nvidia-smi", nil },
		func(string) (os.FileInfo, error) { t.Fatal("stat must not be called on a PATH hit"); return nil, nil },
	)
	if got != "/usr/bin/nvidia-smi" {
		t.Fatalf("PATH hit: got %q", got)
	}

	// The WSL2 location: present on disk but never on the systemd PATH —
	// the exact shape that reported gpu_count=0 on a working RTX 3080.
	got = resolveNvidiaSmi(notFound, func(p string) (os.FileInfo, error) {
		if p == "/usr/lib/wsl/lib/nvidia-smi" {
			return fakeFileInfo{mode: 0o755}, nil
		}
		return nil, os.ErrNotExist
	})
	if got != "/usr/lib/wsl/lib/nvidia-smi" {
		t.Fatalf("WSL fallback: got %q", got)
	}

	// A directory at a candidate path must not be treated as the binary.
	got = resolveNvidiaSmi(notFound, func(p string) (os.FileInfo, error) {
		if p == "/usr/lib/wsl/lib/nvidia-smi" {
			return fakeFileInfo{mode: os.ModeDir | 0o755}, nil
		}
		return nil, os.ErrNotExist
	})
	if got != "nvidia-smi" {
		t.Fatalf("directory candidate: got %q", got)
	}

	// Nothing anywhere: bare name, so exec fails the way it always did.
	if got = resolveNvidiaSmi(notFound, statNone); got != "nvidia-smi" {
		t.Fatalf("no binary: got %q", got)
	}
}

// Which file of the built-in places is taken: the first one that is regular
// and executable, in the order of the list.
func TestResolveNvidiaSmiPlaces(t *testing.T) {
	const wsl, usr, local, opt = "/usr/lib/wsl/lib/nvidia-smi", "/usr/bin/nvidia-smi",
		"/usr/local/bin/nvidia-smi", "/opt/nvidia/bin/nvidia-smi"
	for _, c := range []struct {
		name  string
		files map[string]os.FileMode
		want  string
	}{
		{"all four: the first", map[string]os.FileMode{wsl: 0o755, usr: 0o755, local: 0o755, opt: 0o755}, wsl},
		{"the last three: the second", map[string]os.FileMode{usr: 0o755, local: 0o755, opt: 0o755}, usr},
		{"the last two: the third", map[string]os.FileMode{local: 0o755, opt: 0o755}, local},
		{"only the last", map[string]os.FileMode{opt: 0o755}, opt},
		{"no execute bit: the next place", map[string]os.FileMode{wsl: 0o644, local: 0o755}, local},
		{"no execute bit anywhere: the bare name", map[string]os.FileMode{wsl: 0o644, usr: 0o600}, "nvidia-smi"},
		{"a directory: the next place", map[string]os.FileMode{wsl: os.ModeDir | 0o755, opt: 0o755}, opt},
		{"one execute bit is enough", map[string]os.FileMode{usr: 0o654}, usr},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := resolveNvidiaSmi(
				func(string) (string, error) { return "", errors.New("not in PATH") },
				func(p string) (os.FileInfo, error) {
					if mode, ok := c.files[p]; ok {
						return fakeFileInfo{mode: mode}, nil
					}
					return nil, os.ErrNotExist
				},
			)
			if got != c.want {
				t.Fatalf("got %q, want %q", got, c.want)
			}
		})
	}
}

// The places are fixed: the launcher's NOO_NVIDIA_SMI_PATHS adds none here,
// whether it names an executable file or the directory it is in. Only the
// test's own directory is looked at on disk, so a real nvidia-smi on the
// machine is not found.
func TestResolveNvidiaSmiTakesNoPlaceFromTheEnvironment(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "nvidia-smi")
	if err := os.WriteFile(file, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{file, dir, dir + " " + file} {
		t.Setenv("NOO_NVIDIA_SMI_PATHS", value)
		got := resolveNvidiaSmi(
			func(string) (string, error) { return "", errors.New("not in PATH") },
			func(p string) (os.FileInfo, error) {
				if p == dir || filepath.Dir(p) == dir {
					return os.Stat(p)
				}
				return nil, os.ErrNotExist
			},
		)
		if got != "nvidia-smi" {
			t.Fatalf("NOO_NVIDIA_SMI_PATHS=%q: got %q", value, got)
		}
	}
}

// A deadline miss must be errors.Is-distinguishable from an affirmative
// failure: busyness (nvidia-smi too slow on a saturated GPU) must never be
// classified as "no GPU" — that classification caches sticky and pages the
// operator via gpu_health until the agent restarts.
func TestExecWithinClassifiesDeadlineVsFailure(t *testing.T) {
	_, err := execWithin(100*time.Millisecond, "sleep", "1")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("slow command: want DeadlineExceeded, got %v", err)
	}

	_, err = execWithin(time.Second, "definitely-not-a-binary-noo-test")
	if err == nil || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("missing binary: want a non-deadline error, got %v", err)
	}
}

// The deadline must hold even when the child cannot be reaped on time.
// `sh -c "sleep 3 & sleep 3"`: SIGKILL takes the shell, but the sleep it
// backgrounded inherited stdout, so cmd.Output would sit on that pipe for
// the full three seconds — thirty times the budget. That is the shape that
// silenced host3 (a stuck nvidia-smi on a saturated WSL2 GPU) for minutes
// at a time while every caller believed it had a five-second probe.
func TestExecWithinReturnsAtTheDeadlineWhenTheChildCannotBeReaped(t *testing.T) {
	start := time.Now()
	_, err := execWithin(100*time.Millisecond, "sh", "-c", "sleep 3 & sleep 3")
	took := time.Since(start)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("want DeadlineExceeded, got %v", err)
	}
	if took > time.Second {
		t.Fatalf("returned after %v; the 100ms deadline was not honoured", took)
	}

	// While that child is still outstanding, a second call for the same
	// command does not spawn another copy to get stuck behind it: it
	// answers at once, and the answer still reads as a deadline miss.
	start = time.Now()
	_, err = execWithin(time.Second, "sh", "-c", "true")
	if !errors.Is(err, ErrProbeStuck) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("second call while stuck: want ErrProbeStuck wrapping DeadlineExceeded, got %v", err)
	}
	if since := time.Since(start); since > 100*time.Millisecond {
		t.Fatalf("second call while stuck took %v; it must not wait", since)
	}

	// A different command is not held hostage by it.
	if out, err := execWithin(time.Second, "echo", "ok"); err != nil || out != "ok\n" {
		t.Fatalf("unrelated command while sh is stuck: out=%q err=%v", out, err)
	}

	// Once the kernel lets go, the gate clears and the command runs again.
	deadline := time.Now().Add(8 * time.Second)
	for stuckCount("sh") > 0 {
		if time.Now().After(deadline) {
			t.Fatal("stuck count for sh never cleared after the child exited")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if out, err := execWithin(time.Second, "sh", "-c", "echo back"); err != nil || out != "back\n" {
		t.Fatalf("after the stuck child exited: out=%q err=%v", out, err)
	}
}
