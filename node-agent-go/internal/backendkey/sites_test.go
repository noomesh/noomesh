// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package backendkey

import (
	"go/ast"
	"go/parser"
	"go/token"
	"sort"
	"strconv"
	"testing"
)

// engineNames are the engine kinds a comparison may name.
var engineNames = map[string]bool{"vllm": true, "vllm-secondary": true, "llamacpp": true, "ollama": true}

// kindSites are the files whose backend checks ask the engine KIND; an exact
// comparison of a backend with an engine name there must go through this
// package. exactSites are the functions that stay on the exact key (a fixed
// container, port, door or file per engine, or a name the operator typed), with
// the reason; a later slice gives them a lane-aware name.
var kindSites = []string{
	"../api/backend_metrics.go",
	"../api/backend_serving.go",
	"../reconcile/vllm_floor.go",
	"../docker/client.go",
	"../docker/backends.go",
	"../docker/llamacpp_gpu.go",
	"../gpuyield/yield.go",
}

// exactSites: file -> function -> reason. A comparison inside one of these is
// not a finding.
var exactSites = map[string]map[string]string{
	"../docker/client.go": {
		"RunningBackends": "reads the model off a container whose key is its fixed container name",
		"BackendURL":      "door and container naming: the URL names a fixed container per engine",
		"backendDialURL":  "door and container naming: the dial host names a fixed container per engine",
	},
	"../docker/backends.go": {
		"StartBackendSDK":     "launch recipe: container, port and door come from the engine's spec",
		"ReleaseBackendImage": "launch recipe: the image per engine's spec",
		"ExpectsGGUFModel":    "launch recipe: the model format per engine's spec",
		"hardenedDefault":     "launch recipe: the container hardening per engine's spec",
		"hfBackend":           "launch recipe: the weights source per engine's spec",
		"cpuTargetEnv":        "launch recipe: the CPU-target env per engine's spec",
		"effectiveTarget":     "launch recipe: the target an engine's spec starts on",
		"preseedGGUF":         "launch recipe: the weights pre-seed per engine's spec",
	},
}

// exactComparisons returns "func: left op right" for every ==/!= between an
// expression and an engine-name literal, and "func: case name" for a switch case
// naming an engine, in file path.
func exactComparisons(t *testing.T, path string) []string {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var hits []string
	for _, d := range f.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		name := fn.Name.Name
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.BinaryExpr:
				if x.Op != token.EQL && x.Op != token.NEQ {
					return true
				}
				for _, side := range []ast.Expr{x.X, x.Y} {
					if lit, ok := side.(*ast.BasicLit); ok && lit.Kind == token.STRING {
						if s, err := strconv.Unquote(lit.Value); err == nil && engineNames[s] {
							hits = append(hits, name+": "+x.Op.String()+" "+s)
						}
					}
				}
			case *ast.CaseClause:
				for _, e := range x.List {
					if lit, ok := e.(*ast.BasicLit); ok && lit.Kind == token.STRING {
						if s, err := strconv.Unquote(lit.Value); err == nil && engineNames[s] {
							hits = append(hits, name+": case "+s)
						}
					}
				}
			}
			return true
		})
	}
	sort.Strings(hits)
	return hits
}

// TestKindSitesUseTheHelper fails when an exact engine-name comparison on a
// backend appears in a kind site's file outside exactSites.
func TestKindSitesUseTheHelper(t *testing.T) {
	for _, path := range kindSites {
		for _, h := range exactComparisons(t, path) {
			fn := h[:indexByte(h, ':')]
			if _, ok := exactSites[path][fn]; ok {
				continue
			}
			t.Errorf("%s: %s — ask backendkey.IsKind/KindOf, or add the function to exactSites with its reason", path, h)
		}
	}
}

func indexByte(s string, c byte) int {
	for i := 0; i < len(s); i++ {
		if s[i] == c {
			return i
		}
	}
	return len(s)
}
