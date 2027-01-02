// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package hostd

import (
	"os"
	"time"
)

// What the helper writes into the spool (a request's result, its heartbeat, a
// log, a log payload) is read by one rule, whoever reads it. Others write in
// that directory too, for their requests, so a name there does not say who
// wrote the file. A file is read only when
//
//   - it is a regular file, opened without following a link, in a spool that is
//     not a link itself;
//   - it belongs to the owner of the directory the spool is in, to root or to
//     the account that reads it;
//   - it has one name, and neither its group nor everyone can write it: the
//     helper creates these files with mode 0644;
//   - it holds no more than maxSpoolAnswerBytes (a log is read in parts).
//
// All of it is read from the open file, not from its name. The noo CLI
// (noo-cli/src/spool_read.rs) and the gateway (gateway-rust/src/spool_read.rs)
// have the same rule.

// maxSpoolAnswerBytes is the most one of these files may hold.
const maxSpoolAnswerBytes = 16 << 20

// readAnswer reads name in the directory spool, a file the helper wrote.
// os.IsNotExist(err) means that there is none; any other error names the file
// and says why it is not read.
func readAnswer(spool, name string) ([]byte, error) {
	return readAnswerAtMost(spool, name, maxSpoolAnswerBytes)
}

func readAnswerAtMost(spool, name string, max int64) ([]byte, error) {
	d, err := openSpoolDir(spool)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	return d.readAnswer(name, max)
}

// OpenAnswer opens the file at path, in a spool, for a reader that follows it.
// The errors are those of readAnswer.
func OpenAnswer(path string) (*os.File, error) {
	dir, name := splitSpoolPath(path)
	d, err := openSpoolDir(dir)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	return d.openAnswer(name)
}

const (
	// resultLife is how long a result stays in the controller's spool. The
	// gateway counts its GPU recoveries from the results, and remembers what it
	// told about one for the same time (TOLD_FOR_SECS in gpu_recover.rs).
	resultLife = 30 * 24 * time.Hour
	// resultSweep is how often a running helper looks for older ones.
	resultSweep = 24 * time.Hour
)

// dropOldResults removes the results in the controller's spool that are older
// than resultLife. Nothing else removes them there; a node's spool is the
// agent's.
func (e *Engine) dropOldResults() {
	if e.Mode == ModeWorker {
		return
	}
	if n := spoolRemoveOlder(e.Spool, resultSuffix, nowUTC().Add(-resultLife)); n > 0 {
		e.logf("removed %d result(s) older than %d days from the spool", n, int(resultLife.Hours()/24))
	}
}
