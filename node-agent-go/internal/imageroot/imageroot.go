// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

// Package imageroot is THE declared home of the image registry namespace for
// node-agent-go. The shell twin is scripts/lib-dist.sh::release_image_namespace
// and the Rust twin is noo-cli/src/registry.rs::IMAGE_NAMESPACE;
// tests/test_image_namespace_*.py fail if the three disagree or a literal
// appears anywhere else.
//
// It imports nothing, so that the node agent and noo-hostd both read it.
package imageroot

// Prefix is the namespace release images are published under.
const Prefix = "ghcr.io/noomesh"

// Root is Prefix as a registry root: it matches any repository below it.
const Root = Prefix + "/"
