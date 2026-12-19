// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package mcpsrv

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The exfiltration hole: cmd.Env = os.Environ() handed every stdio MCP
// server the agent's whole environment — NOO_CLUSTER_SECRET,
// NOO_NODE_AGENT_TOKEN, NATS_PASSWORD — as a user in the docker group.
func TestScrubbedEnvCarriesNoAgentSecrets(t *testing.T) {
	t.Setenv("NOO_CLUSTER_SECRET", "fleet-secret-value")
	t.Setenv("NOO_NODE_AGENT_TOKEN", "node-token-value")
	t.Setenv("NATS_PASSWORD", "nats-password-value")
	t.Setenv("PATH", "/usr/bin:/bin")

	env := ScrubbedEnv(map[string]string{"GITHUB_TOKEN": "from-the-node-secrets-file"}, false)
	joined := strings.Join(env, "\n")

	for _, leaked := range []string{"fleet-secret-value", "node-token-value", "nats-password-value",
		"NOO_CLUSTER_SECRET", "NOO_NODE_AGENT_TOKEN", "NATS_PASSWORD"} {
		if strings.Contains(joined, leaked) {
			t.Errorf("scrubbed env leaked %q:\n%s", leaked, joined)
		}
	}
	if !strings.Contains(joined, "PATH=/usr/bin:/bin") {
		t.Errorf("PATH must be inherited so the command resolves:\n%s", joined)
	}
	if !strings.Contains(joined, "GITHUB_TOKEN=from-the-node-secrets-file") {
		t.Errorf("the placement's own resolved values must be present:\n%s", joined)
	}

	// The contained form drops what the IMAGE supplies. The agent's PATH
	// describes the agent's filesystem, and injecting it into a container
	// overrides the image's own with directories that are not in it.
	contained := strings.Join(ScrubbedEnv(map[string]string{"GITHUB_TOKEN": "x"}, true), "\n")
	if strings.Contains(contained, "PATH=") || strings.Contains(contained, "HOME=") {
		t.Errorf("a contained server must not inherit the agent's PATH/HOME:\n%s", contained)
	}
	if !strings.Contains(contained, "GITHUB_TOKEN=x") {
		t.Errorf("the placement's own values are still passed:\n%s", contained)
	}
	for _, leaked := range []string{"fleet-secret-value", "node-token-value", "nats-password-value"} {
		if strings.Contains(contained, leaked) {
			t.Errorf("contained env leaked %q:\n%s", leaked, contained)
		}
	}
}

// The sibling hole, no exec required: ResolveRefs used to resolve $NAME from
// the process environment, so a streamable_http placement with
// headers:{"X":"$NOO_CLUSTER_SECRET"} POSTed the fleet secret to any URL.
func TestSecretRefsResolveOnlyFromTheNodeLocalFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "mcp-secrets.env")
	if err := os.WriteFile(path, []byte("# node-local\nGITHUB_TOKEN=ghp_from_file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(SecretsFileEnv, path)
	t.Setenv("NOO_CLUSTER_SECRET", "fleet-secret-value")
	ResetSecretsCache()
	t.Cleanup(ResetSecretsCache)

	got, err := ResolveRefs(map[string]string{"X": "$GITHUB_TOKEN"}, SecretLookup)
	if err != nil {
		t.Fatalf("a name in the node's own secrets file must resolve: %v", err)
	}
	if got["X"] != "ghp_from_file" {
		t.Errorf("got %v", got)
	}

	// The fleet secret is in this process's environment and must stay
	// unreachable from a placement.
	if _, err := ResolveRefs(map[string]string{"X": "$NOO_CLUSTER_SECRET"}, SecretLookup); err == nil {
		t.Fatal("a placement must not be able to name the agent's own environment")
	}
}

// secretsAt points the agent at a scratch secrets file and starts from a
// cold cache.
func secretsAt(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "mcp-secrets.env")
	t.Setenv(SecretsFileEnv, path)
	ResetSecretsCache()
	t.Cleanup(ResetSecretsCache)
	return path
}

func TestSecretAddedAfterFirstLookupIsFoundWithoutARestart(t *testing.T) {
	path := secretsAt(t)
	if err := os.WriteFile(path, []byte("# node-local\nEXAMPLE_ONE=one\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if v, ok := SecretLookup("EXAMPLE_ONE"); !ok || v != "one" {
		t.Fatalf("first lookup: %q %v", v, ok)
	}
	if _, ok := SecretLookup("EXAMPLE_AUTH"); ok {
		t.Fatal("a name not in the file resolved")
	}
	// An in-place append: same inode, larger size.
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("EXAMPLE_AUTH=\"Bearer tok\"\n"); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if v, ok := SecretLookup("EXAMPLE_AUTH"); !ok || v != "Bearer tok" {
		t.Fatalf("a line added after the first lookup must be found: %q %v", v, ok)
	}
	if v, ok := SecretLookup("EXAMPLE_ONE"); !ok || v != "one" {
		t.Fatalf("an earlier line is still found: %q %v", v, ok)
	}
}

func TestSecretFileCreatedAfterAMissingFileIsFound(t *testing.T) {
	path := secretsAt(t)
	if _, ok := SecretLookup("EXAMPLE_AUTH"); ok {
		t.Fatal("a missing file holds no secrets")
	}
	if err := os.WriteFile(path, []byte("EXAMPLE_AUTH=v\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if v, ok := SecretLookup("EXAMPLE_AUTH"); !ok || v != "v" {
		t.Fatalf("%q %v", v, ok)
	}
}

func TestSecretChangedValueIsSeenAfterAtomicReplace(t *testing.T) {
	path := secretsAt(t)
	write := func(content string) {
		tmp := path + ".tmp"
		if err := os.WriteFile(tmp, []byte(content), 0o640); err != nil {
			t.Fatal(err)
		}
		// Same length and the same modification time: only the inode differs.
		if err := os.Chtimes(tmp, time.Unix(1_700_000_000, 0), time.Unix(1_700_000_000, 0)); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp, path); err != nil {
			t.Fatal(err)
		}
	}
	write("EXAMPLE_AUTH=aaaa\n")
	if v, _ := SecretLookup("EXAMPLE_AUTH"); v != "aaaa" {
		t.Fatalf("got %q", v)
	}
	write("EXAMPLE_AUTH=bbbb\n")
	if v, _ := SecretLookup("EXAMPLE_AUTH"); v != "bbbb" {
		t.Fatalf("a changed value must be seen: got %q", v)
	}
}

func TestSecretFileRemovedYieldsUnresolved(t *testing.T) {
	path := secretsAt(t)
	if err := os.WriteFile(path, []byte("EXAMPLE_AUTH=v\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveRefs(map[string]string{"H": "$EXAMPLE_AUTH"}, SecretLookup); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	_, err := ResolveRefs(map[string]string{"H": "$EXAMPLE_AUTH"}, SecretLookup)
	if err == nil || !strings.Contains(err.Error(), "unresolved secret reference") {
		t.Fatalf("a removed file must leave the name unresolved: %v", err)
	}
	if !strings.Contains(err.Error(), "noo node mcp-secret set") {
		t.Errorf("the error must name the command that sets it: %v", err)
	}
}

func TestSecretFileUnreadableThenReadableRecovers(t *testing.T) {
	path := secretsAt(t)
	// A directory at the path stats fine and cannot be read as a file.
	if err := os.Mkdir(path, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, ok := SecretLookup("EXAMPLE_AUTH"); ok {
		t.Fatal("an unreadable file must not resolve anything")
	}
	_, err := ResolveRefs(map[string]string{"H": "$EXAMPLE_AUTH"}, SecretLookup)
	if err == nil || !strings.Contains(err.Error(), "unresolved secret reference") {
		t.Fatalf("an unreadable file surfaces as unresolved: %v", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("EXAMPLE_AUTH=back\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if v, ok := SecretLookup("EXAMPLE_AUTH"); !ok || v != "back" {
		t.Fatalf("once readable the file must be read again: %q %v", v, ok)
	}
}
