// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//go:build !unix

package hostd

import "os"

// See spool_fd_other.go: the spool is unusable here.

func EnsureControllerSpool(_, spool string) (note string, err error) {
	return "", os.MkdirAll(spool, 0o755)
}

func OpenSpoolLog(string, string, string) (*os.File, error) { return nil, errNoSpoolFD }
