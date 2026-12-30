// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package docker

import "github.com/noomesh/noomesh/node-agent-go/internal/imageroot"

// The image registry namespace is declared in internal/imageroot.
//
// THE FLIP to the public org has happened: the declared namespace is the only
// root the allow-list accepts: the move is a full replacement, the pre-move
// org is not recognised.

// DefaultImagePrefix is where release images are pulled from when
// NOO_IMAGE_PREFIX is unset. An operator-set prefix always wins. ABSENT env
// means this default; a set-but-blank env is treated as absent.
const DefaultImagePrefix = imageroot.Prefix

// managedRegistryRoots are the registry roots a controller-supplied image may
// live under (an entry ending in "/" matches any repository below it).
var managedRegistryRoots = []string{
	imageroot.Root,
}
