// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//go:build unix

package hostd

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Rung 5 reads its keep file from, and writes its report into, the spool and
// nowhere else, and follows no link at either name.

// currentKeep is a keep file rung 5 believes.
func currentKeep() keepFile {
	return keepFile{Version: 1, MaxAgeSeconds: 3600, WrittenAt: time.Now().UTC().Format(time.RFC3339),
		Namespaces: []string{nsNoo}, Keep: []keepEntry{{Ref: nsNoo + "gateway@sha256:" + h64("1"), Why: "stack.lock"}}}
}

// oneSuperseded makes the fake docker hold one unused image of ours that
// currentKeep does not name.
func oneSuperseded(fr *fakeRunner) {
	fr.stdout["ps -aq --no-trunc"] = ""
	fr.stdout["image ls -aq --no-trunc"] = iid("c") + "\n"
	fr.stdout["--format {{.Id}}|{{json"] = iid("c") + `|[]|["` + nsNoo + "gateway@sha256:" + h64("9") + `"]|10` + "\n"
	fr.stdout["system df -v"] = "{}"
}

func readReport(t *testing.T, spool string) (dryRun bool, images int) {
	t.Helper()
	p := filepath.Join(spool, imageReportBasename)
	st, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	if !st.Mode().IsRegular() {
		t.Fatalf("the report is %v, want a regular file", st.Mode())
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var rep struct {
		DryRun bool           `json:"dry_run"`
		Images []imageVerdict `json:"images"`
	}
	if err := json.Unmarshal(b, &rep); err != nil {
		t.Fatalf("the report is not JSON: %v\n%s", err, b)
	}
	return rep.DryRun, len(rep.Images)
}

// Every keep= in a request must name the spool's own file, whichever comes
// first.
func TestOneKeepFileOutsideTheSpoolRefusesARequestWithSeveral(t *testing.T) {
	for _, outsideFirst := range []bool{true, false} {
		e, fr := testEngine(t)
		oneSuperseded(fr)
		outside := "keep=" + writeKeep(t, t.TempDir(), currentKeep())
		writeKeep(t, e.Spool, currentKeep())
		args := []string{"dry_run=false", "only=superseded-images", "keep=spool", outside}
		if outsideFirst {
			args[2], args[3] = args[3], args[2]
		}
		r := queue(t, e, "c", Command{Op: "disk-reclaim", Service: "docker", Args: args})
		if r.OK || !strings.Contains(r.Stderr, "refused") || len(fr.calls) != 0 {
			t.Errorf("%v: %+v, ran %v", args, r, fr.joined())
		}
	}
	e, fr := testEngine(t)
	oneSuperseded(fr)
	keep := writeKeep(t, e.Spool, currentKeep())
	r := queue(t, e, "c", Command{Op: "disk-reclaim", Service: "docker",
		Args: []string{"only=superseded-images", "keep=spool", "keep=" + keep}})
	if !r.OK || strings.Contains(r.Stderr, "SKIPPED") {
		t.Errorf("two spellings of the spool's own keep file: %+v", r)
	}
}

func TestAKeepFileOutsideTheSpoolIsRefusedBeforeAnythingRuns(t *testing.T) {
	for _, mode := range []string{ModeController, ModeWorker} {
		for _, dry := range []string{"dry_run=true", "dry_run=false"} {
			for _, only := range []bool{true, false} {
				e, fr := testEngine(t)
				e.Mode = mode
				oneSuperseded(fr)
				outside := t.TempDir()
				keep := writeKeep(t, outside, currentKeep())
				writeKeep(t, e.Spool, currentKeep())
				args := []string{dry, "watermark=1", "keep=" + keep}
				if only {
					args = append(args, "only=superseded-images")
				}
				r := queue(t, e, "c", Command{Op: "disk-reclaim", Service: "docker", Args: args})
				if r.OK || r.RC == 0 || !strings.Contains(r.Stderr, "refused") || !strings.Contains(r.Stderr, keep) {
					t.Errorf("%s %v: want a refusal naming the path, got %+v", mode, args, r)
				}
				if len(fr.calls) != 0 {
					t.Errorf("%s %v: ran %v", mode, args, fr.joined())
				}
				entries, err := os.ReadDir(outside)
				if err != nil || len(entries) != 1 || entries[0].Name() != imageKeepBasename {
					t.Errorf("%s %v: the other directory holds %v (%v)", mode, args, entries, err)
				}
				if _, err := os.Lstat(filepath.Join(e.Spool, imageReportBasename)); !os.IsNotExist(err) {
					t.Errorf("%s %v: a refused request left a report: %v", mode, args, err)
				}
			}
		}
	}
}

func TestTheReportIsWrittenInTheSpoolInBothModesDryAndLive(t *testing.T) {
	for _, mode := range []string{ModeController, ModeWorker} {
		for _, dry := range []bool{true, false} {
			for _, token := range []bool{true, false} {
				e, fr := testEngine(t)
				e.Mode = mode
				oneSuperseded(fr)
				keep := writeKeep(t, e.Spool, currentKeep())
				if token {
					keep = "spool"
				}
				arg := "dry_run=false"
				if dry {
					arg = "dry_run=true"
				}
				r := queue(t, e, "c", Command{Op: "disk-reclaim", Service: "docker",
					Args: []string{arg, "only=superseded-images", "keep=" + keep}})
				if !r.OK || strings.Contains(r.Stderr, "SKIPPED") || strings.Contains(r.Stderr, "not written") {
					t.Fatalf("%s %s keep=%s: %+v", mode, arg, keep, r)
				}
				if gotDry, n := readReport(t, e.Spool); gotDry != dry || n != 1 {
					t.Errorf("%s %s keep=%s: report dry_run=%v with %d image(s)", mode, arg, keep, gotDry, n)
				}
			}
		}
	}
}

// Whichever way a request reaches rung 5, its report names that request.
func TestTheReportNamesItsRequest(t *testing.T) {
	for _, args := range [][]string{
		{"dry_run=true", "only=superseded-images"},
		{"dry_run=false", "only=superseded-images"},
		{"dry_run=true", "watermark=1"},
		{"dry_run=false", "watermark=1"},
	} {
		e, fr := testEngine(t)
		oneSuperseded(fr)
		writeKeep(t, e.Spool, currentKeep())
		for _, name := range []string{"171-0a", "172-0b"} {
			r := queue(t, e, name, Command{Op: "disk-reclaim", Service: "docker", Args: append([]string{"keep=spool"}, args...)})
			b, err := os.ReadFile(filepath.Join(e.Spool, imageReportBasename))
			if err != nil {
				t.Fatalf("%v: %v; %+v", args, err, r)
			}
			var rep struct {
				Request string `json:"request"`
			}
			if err := json.Unmarshal(b, &rep); err != nil || rep.Request != name {
				t.Errorf("%v: the report of %s names %q (%v)", args, name, rep.Request, err)
			}
		}
	}
}

// A link at the report's name, or at a temp name beside it, is replaced or
// left alone; what it points at never changes.
func TestTheReportIsNotWrittenThroughALink(t *testing.T) {
	for _, name := range []string{imageReportBasename, "." + imageReportBasename + ".tmp", imageReportBasename + ".tmp"} {
		for _, dry := range []string{"dry_run=true", "dry_run=false"} {
			e, fr := testEngine(t)
			oneSuperseded(fr)
			writeKeep(t, e.Spool, currentKeep())
			canary := plantCanary(t, canaryBody)
			if err := os.Symlink(canary, filepath.Join(e.Spool, name)); err != nil {
				t.Fatal(err)
			}
			r := queue(t, e, "c", Command{Op: "disk-reclaim", Service: "docker",
				Args: []string{dry, "only=superseded-images", "keep=spool"}})
			if !r.OK {
				t.Fatalf("%s %s: %+v", name, dry, r)
			}
			assertCanary(t, canary, canaryBody)
			// readReport also asserts that the final name is a regular file.
			if _, n := readReport(t, e.Spool); n != 1 {
				t.Errorf("%s %s: the report holds %d image(s)", name, dry, n)
			}
		}
	}
}

func TestTheReportIsNotWrittenThroughALinkedDirectory(t *testing.T) {
	target := t.TempDir()
	link := filepath.Join(t.TempDir(), "spool")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := writeImageReport(link, "c", true, nil, 0); err == nil {
		t.Error("a linked directory was accepted")
	}
	if entries, err := os.ReadDir(target); err != nil || len(entries) != 0 {
		t.Errorf("the link's target holds %v (%v)", entries, err)
	}
}

// A report that cannot be written is said in the result.
func TestAReportThatIsNotWrittenIsSaid(t *testing.T) {
	for _, dry := range []string{"dry_run=true", "dry_run=false"} {
		e, fr := testEngine(t)
		var logs []string
		e.Logf = func(f string, a ...any) { logs = append(logs, fmt.Sprintf(f, a...)) }
		oneSuperseded(fr)
		writeKeep(t, e.Spool, currentKeep())
		if err := os.Mkdir(filepath.Join(e.Spool, "."+imageReportBasename+".tmp"), 0o755); err != nil {
			t.Fatal(err)
		}
		r := queue(t, e, "c", Command{Op: "disk-reclaim", Service: "docker",
			Args: []string{dry, "only=superseded-images", "keep=spool"}})
		if !strings.Contains(r.Stderr, "the per-image report was not written") || strings.Contains(r.Stderr, "per image in") {
			t.Errorf("%s: %+v", dry, r)
		}
		if !strings.Contains(strings.Join(logs, "\n"), "WARN image retention: the per-image report was not written") {
			t.Errorf("%s: not logged: %v", dry, logs)
		}
	}
}

func TestTheKeepFileIsNotReadThroughALinkedSpool(t *testing.T) {
	e, fr := testEngine(t)
	oneSuperseded(fr)
	writeKeep(t, e.Spool, currentKeep())
	link := filepath.Join(t.TempDir(), "spool")
	if err := os.Symlink(e.Spool, link); err != nil {
		t.Fatal(err)
	}
	line, _ := e.supersededImages(context.Background(), "c", filepath.Join(link, imageKeepBasename), true)
	if !strings.Contains(line, "SKIPPED") || !strings.Contains(line, "cannot be read") || len(fr.calls) != 0 {
		t.Errorf("%s; ran %v", line, fr.joined())
	}
}

// rungWithSource runs rung 5 with a keep file built from the file at source,
// whose content hashes to sum. It fails when the rung does not return.
func rungWithSource(t *testing.T, mode, source, sum string) string {
	t.Helper()
	e, fr := testEngine(t)
	e.Mode = mode
	oneSuperseded(fr)
	k := currentKeep()
	k.Sources = []keepSource{{Path: source, SHA256: sum}}
	keep := writeKeep(t, e.Spool, k)
	said := make(chan string, 1)
	go func() {
		line, _ := e.supersededImages(context.Background(), "c", keep, true)
		said <- line
	}()
	select {
	case line := <-said:
		return line
	case <-time.After(10 * time.Second):
		t.Fatalf("the read of %s did not return", source)
		return ""
	}
}

// A controller's keep file names the locks it was built from: regular files
// up to the cap, directly or through a link.
func TestASourceIsARegularFileUpToTheCap(t *testing.T) {
	dir := t.TempDir()
	body := []byte("# stack v0.6.24\n")
	lock, link, pipe := filepath.Join(dir, "stack.lock"), filepath.Join(dir, "link"), filepath.Join(dir, "pipe")
	if err := os.WriteFile(lock, body, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(lock, link); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(pipe, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{lock, link} {
		if line := rungWithSource(t, ModeController, p, sha(body)); strings.Contains(line, "SKIPPED") {
			t.Errorf("%s: %s", p, line)
		}
	}
	// The big file's hash is right, so only its size refuses it.
	big := make([]byte, maxImageKeepBytes+1)
	bigPath := filepath.Join(dir, "big")
	if err := os.WriteFile(bigPath, big, 0o644); err != nil {
		t.Fatal(err)
	}
	for p, why := range map[string]string{bigPath: errTooLarge.Error(), pipe: errNotRegular.Error()} {
		line := rungWithSource(t, ModeController, p, sha(big))
		if !strings.Contains(line, "SKIPPED") || !strings.Contains(line, "cannot be read now") || !strings.Contains(line, why) {
			t.Errorf("%s: %s", p, line)
		}
	}
	if b, err := readRegularFile(lock, int64(len(body))); err != nil || string(b) != string(body) {
		t.Errorf("a file of exactly the cap: %q %v", b, err)
	}
}

// The agent's keep file is judged by its age. One that names sources is not
// used, and the source is not read, however well it hashes.
func TestANodesKeepFileNamesNoSources(t *testing.T) {
	body := []byte("x")
	source := filepath.Join(t.TempDir(), "source")
	if err := os.WriteFile(source, body, 0o644); err != nil {
		t.Fatal(err)
	}
	line := rungWithSource(t, ModeWorker, source, sha(body))
	if !strings.Contains(line, "SKIPPED") || !strings.Contains(line, errNodeSources.Error()) {
		t.Errorf("%s", line)
	}
}

// Only a regular file is read as the keep file: a link to a perfectly good
// one, or a pipe, skips the rung.
func TestAKeepFileThatIsNotARegularFileIsNotRead(t *testing.T) {
	good := writeKeep(t, t.TempDir(), currentKeep())
	for name, place := range map[string]func(p string) error{
		"link": func(p string) error { return os.Symlink(good, p) },
		"pipe": func(p string) error { return syscall.Mkfifo(p, 0o644) },
	} {
		for _, dry := range []bool{true, false} {
			e, fr := testEngine(t)
			oneSuperseded(fr)
			keep := filepath.Join(e.Spool, imageKeepBasename)
			if err := place(keep); err != nil {
				t.Fatal(err)
			}
			said := make(chan string, 1)
			go func() {
				line, _ := e.supersededImages(context.Background(), "c", keep, dry)
				said <- line
			}()
			select {
			case line := <-said:
				if !strings.Contains(line, "SKIPPED") {
					t.Errorf("%s dry=%v: %s", name, dry, line)
				}
			case <-time.After(10 * time.Second):
				t.Fatalf("%s dry=%v: the read did not return", name, dry)
			}
			if len(fr.calls) != 0 {
				t.Errorf("%s dry=%v: ran %v", name, dry, fr.joined())
			}
			if _, err := os.Lstat(filepath.Join(e.Spool, imageReportBasename)); !os.IsNotExist(err) {
				t.Errorf("%s dry=%v: a report was written: %v", name, dry, err)
			}
		}
	}
}
