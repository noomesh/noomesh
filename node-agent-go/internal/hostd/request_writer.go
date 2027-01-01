// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package hostd

import (
	"os"
	"os/user"
	"strconv"
)

// The helper takes a request, and the image keep file, only from an account
// that writes them on this install. The file's owner is the account that wrote
// it; it is read from the open file, not from its name
// (request_writer_unix.go).
//
//	controller  the spool directory's owner (the install's owner) and the
//	            gateway
//	worker      the spool directory's owner and the node agent's account
//	both        root, which needs no helper to act on this machine (`sudo noo`,
//	            a root-owned install), and the helper's own account
//
// The gateway's uid is part of its image, as its group is (gatewayGID), so
// neither the unit nor the environment names it.

// gatewayUID is the uid the gateway container runs as.
const gatewayUID = 65532

// agentAccount is the account noo-node-agent.service names in User=.
const agentAccount = "noo-agent"

// agentUID is the uid of agentAccount, when this machine has it. A variable so
// that tests do not depend on the machine's accounts.
var agentUID = func() (uint32, bool) {
	u, err := user.Lookup(agentAccount)
	if err != nil {
		return 0, false
	}
	uid, err := strconv.ParseUint(u.Uid, 10, 32)
	return uint32(uid), err == nil
}

// writerSet is who may write a file in this mode, in a spool that belongs to
// spoolOwner.
type writerSet func(mode string, spoolOwner uint32) []uint32

// requestWriters is who the helper takes requests from.
func requestWriters(mode string, spoolOwner uint32) []uint32 {
	writers := []uint32{spoolOwner, 0, uint32(os.Geteuid())}
	if mode != ModeWorker {
		return append(writers, gatewayUID)
	}
	if uid, ok := agentUID(); ok {
		writers = append(writers, uid)
	}
	return writers
}

// keepWriters is who the helper takes the image keep file from. On a
// controller the noo CLI writes it, as the spool's owner or as root, and the
// helper's own account is taken too; the gateway only names it in a request.
func keepWriters(mode string, spoolOwner uint32) []uint32 {
	if mode != ModeWorker {
		return []uint32{spoolOwner, 0, uint32(os.Geteuid())}
	}
	return requestWriters(mode, spoolOwner)
}

// fileRule is what a file the helper acts on must be: of one of the writers,
// and with none of the mode bits of noWrite.
type fileRule struct {
	writers writerSet
	noWrite uint32
}

var (
	// A request may have group write: the spool's group is the gateway's, and
	// a file in it that the group wrote is still judged by its owner.
	requestRule = fileRule{writers: requestWriters, noWrite: 0o002}
	// The keep file says what is not removed, so its content is its owner's
	// alone. The noo CLI and the node agent create it with mode 0644.
	keepRule = fileRule{writers: keepWriters, noWrite: 0o022}
)

// logOwners is whose existing file the helper appends its log to. On a node
// the helper is root and the spool is the agent's, so it is root's file only.
// On a controller it may be the install owner's too: `sudo noo-hostd drain`
// goes on with the log the owner's helper began.
func logOwners(mode string, spoolOwner uint32) []uint32 {
	if mode == ModeWorker {
		return []uint32{0, uint32(os.Geteuid())}
	}
	return []uint32{spoolOwner, 0, uint32(os.Geteuid())}
}
