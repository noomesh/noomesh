// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//go:build !unix

package hostd

import (
	"errors"
	"os/exec"
)

// No process groups and no flock here: this file only lets the package build
// (see lock_other.go).

func ownGroup(*exec.Cmd) {}

func signalGroup(cmd *exec.Cmd, _ bool) error { return cmd.Process.Kill() }

var errSpoolFileLocked = errors.New("locked by another process")

func lockSpoolFile(string, string) (func(), error) { return func() {}, nil }
