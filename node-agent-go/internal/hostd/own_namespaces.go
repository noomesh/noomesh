// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package hostd

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"

	"github.com/noomesh/noomesh/node-agent-go/internal/imageroot"
)

// The controller's image retention removes images in the install's own
// namespaces only. The helper reads them itself: the registry root the stack
// is released under, and the repository of every image pinned in addons.lock
// and addons.lock.prev. A keep file may name fewer; another one it names is
// ignored, and that is said.
//
// On a node the keep file's namespaces stand as they are: the repositories of
// the add-on workloads placed there come from the controller's desired config,
// which the node agent has and this helper does not. Its writer is checked as
// a request's is.

// addonPin is what the helper reads of a pin (noo-cli/src/addons/pins.rs).
type addonPin struct {
	Images map[string]string `json:"images"`
	// PulledFrom, when set, is where Docker holds the images: the same
	// repository under the host of this root.
	PulledFrom string `json:"pulled_from"`
}

// repositories are the pin's, as namespaces: one repository each, with the
// name Docker holds it under.
func (p addonPin) repositories() []string {
	var out []string
	host, _, _ := strings.Cut(strings.TrimSpace(p.PulledFrom), "/")
	for _, ref := range p.Images {
		if !digestRefRe.MatchString(ref) {
			continue
		}
		signed, rest, ok := strings.Cut(refRepo(ref), "/")
		if !ok {
			continue
		}
		if host != "" {
			signed = host
		}
		out = append(out, signed+"/"+rest+"/")
	}
	return out
}

// ownNamespaces are the install's, as `<registry host>/<path>/`. A pins file
// that cannot be read adds none.
func (e *Engine) ownNamespaces() []string {
	own := []string{imageroot.Root}
	for _, name := range []string{"addons.lock", "addons.lock.prev"} {
		b, err := readRegularFile(filepath.Join(e.Root, name), maxImageKeepBytes)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		var pins map[string]addonPin
		if err == nil {
			err = json.Unmarshal(b, &pins)
		}
		if err != nil {
			e.logf("WARN image retention: the add-on repositories in %s are not known: %v", name, err)
			continue
		}
		for _, p := range pins {
			own = append(own, p.repositories()...)
		}
	}
	return own
}

// keepOwnNamespaces leaves in k the namespaces that are the install's own, or
// inside one, and returns a sentence about the others ("" when there are none).
func (e *Engine) keepOwnNamespaces(k *keepFile) string {
	if e.Mode == ModeWorker {
		return ""
	}
	own := e.ownNamespaces()
	var kept, others []string
	for _, ns := range k.Namespaces {
		if slices.ContainsFunc(own, func(o string) bool { return strings.HasPrefix(ns, o) }) {
			kept = append(kept, ns)
		} else {
			others = append(others, ns)
		}
	}
	k.Namespaces = kept
	if len(others) == 0 {
		return ""
	}
	e.logf("WARN image retention: ignored %d namespace(s) of the keep file that are not this install's: %q", len(others), others)
	return fmt.Sprintf(" — ignored %d namespace(s) of the keep file that are not this install's, the first %q", len(others), firstLine(others[0]))
}
