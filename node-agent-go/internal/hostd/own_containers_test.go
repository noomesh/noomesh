// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package hostd

import (
	"slices"
	"strings"
	"testing"
)

func cid(c string) string { return strings.Repeat(c, 64) }

// ownContainers makes the fake docker hold an install: the gateway, a service
// with two containers, and what the node agent started.
func ownContainers(fr *fakeRunner) {
	fr.stdout["_compose_project_name"] = "compose-project=noomesh"
	fr.stdout["label=com.docker.compose.project=noomesh"] = cid("a") + "|noo-gateway|gateway|False\n" +
		cid("b") + "|noo-worker-1|worker|False\n" + cid("c") + "|noo-worker-2|worker|False\n"
	fr.stdout["label=noo.managed-by=node-agent-go"] = cid("d") + "|noo-vllm||\n"
	fr.stdout["label=noo.managed-by=agent"] = cid("e") + "|noo-wl-rhaddon-main||\n"
}

// A one-off (`docker compose run`) of a service is not the service's container.
func TestAOneOffIsNotTheServicesContainer(t *testing.T) {
	e, fr := testEngine(t)
	ownContainers(fr)
	fr.stdout["label=com.docker.compose.project=noomesh"] = cid("1") + "|noomesh-gateway-run-1|gateway|True\n" +
		cid("a") + "|noo-gateway|gateway|False\n" + cid("2") + "|noomesh-tool-run-1|tool|True\n"
	r := queue(t, e, "c", Command{Op: "restart", Service: "gateway"})
	if got := acted(fr); !r.OK || !slices.Equal(got, []string{"docker restart -- " + cid("a")}) {
		t.Errorf("%+v, ran %v", r, got)
	}
	if r := queue(t, e, "d", Command{Op: "restart", Service: "tool"}); r.OK || len(acted(fr)) != 1 {
		t.Errorf("a service with a one-off only: %+v, ran %v", r, acted(fr))
	}
}

// Stopped containers are listed too: a rebuild whose start failed leaves one.
func TestTheContainersAreListedStoppedOnesIncluded(t *testing.T) {
	e, fr := testEngine(t)
	ownContainers(fr)
	queue(t, e, "c", Command{Op: "restart", Service: "gateway"})
	var got [][]string
	for _, c := range fr.calls {
		if c[0] == "docker" && c[1] == "ps" {
			got = append(got, c)
		}
	}
	labels := []string{"com.docker.compose.project=noomesh", "noo.managed-by=node-agent-go", "noo.managed-by=agent"}
	if len(got) != len(labels) {
		t.Fatalf("listed %v", got)
	}
	for i, l := range labels {
		want := []string{"docker", "ps", "-a", "--no-trunc", "--filter", "label=" + l, "--format",
			`{{.ID}}|{{.Names}}|{{.Label "com.docker.compose.service"}}|{{.Label "com.docker.compose.oneoff"}}`}
		if !slices.Equal(got[i], want) {
			t.Errorf("ran %q, want %q", got[i], want)
		}
	}
}

// acted is every docker call that changes a container.
func acted(fr *fakeRunner) []string {
	var out []string
	for _, c := range fr.calls {
		if c[0] == "docker" && slices.Contains([]string{"restart", "stop", "start"}, c[1]) {
			out = append(out, strings.Join(c, " "))
		}
	}
	return out
}

func TestRestartAndRebuildActOnTheInstallsContainers(t *testing.T) {
	for name, id := range map[string]string{
		"noo-gateway":         cid("a"),
		"gateway":             cid("a"), // the compose service
		"noo-worker-2":        cid("c"),
		"noo-vllm":            cid("d"),
		"noo-wl-rhaddon-main": cid("e"),
	} {
		for op, want := range map[string][]string{
			"restart": {"docker restart -- " + id},
			"rebuild": {"docker stop -- " + id, "docker start -- " + id},
		} {
			e, fr := testEngine(t)
			ownContainers(fr)
			r := queue(t, e, "c", Command{Op: op, Service: name})
			if got := acted(fr); !r.OK || !slices.Equal(got, want) {
				t.Errorf("%s %s: %+v, ran %v, want %v", op, name, r, got, want)
			}
		}
	}
}

func TestANameThatIsNotTheInstallsRunsNothing(t *testing.T) {
	for _, op := range []string{"restart", "rebuild"} {
		for name, said := range map[string]string{
			"other-db":     "is not a service of this install",
			"noo-gatewa":   "is not a service of this install",
			"noo-gateway2": "is not a service of this install",
			cid("a")[:12]:  "is not a service of this install",
			"worker":       "has 2 containers",
		} {
			e, fr := testEngine(t)
			ownContainers(fr)
			r := queue(t, e, "c", Command{Op: op, Service: name})
			if r.OK || r.RC == 0 || !strings.Contains(r.Stderr, said) || !strings.Contains(r.Stderr, "nothing was") {
				t.Errorf("%s %s: %+v", op, name, r)
			}
			if got := acted(fr); len(got) != 0 {
				t.Errorf("%s %s: ran %v", op, name, got)
			}
			for _, call := range fr.calls {
				if slices.Contains(call, name) {
					t.Errorf("%s %s: the name is in %v", op, name, call)
				}
			}
		}
	}
}

// A name that Docker or a shell would read as something else is refused before
// Docker is asked anything.
func TestANameWithOptionOrPathCharactersIsRefusedFirst(t *testing.T) {
	for _, op := range []string{"restart", "rebuild", "recreate"} {
		for _, name := range []string{"-f", "--all", "a/b", "../x", "a b", "a;b", "$(x)", "a|b", "a,b", ""} {
			e, fr := testEngine(t)
			ownContainers(fr)
			r := queue(t, e, "c", Command{Op: op, Service: name})
			if r.OK || r.Stderr != "invalid service" || len(fr.calls) != 0 {
				t.Errorf("%s %q: %+v, ran %v", op, name, r, fr.joined())
			}
		}
	}
}

// The list is of this install's compose project, whatever its name.
func TestTheProjectIsTheInstallsOwn(t *testing.T) {
	e, fr := testEngine(t)
	ownContainers(fr)
	fr.stdout["_compose_project_name"] = "compose-project=noo-two"
	fr.stdout["label=com.docker.compose.project=noo-two"] = cid("f") + "|noo-two-gateway|gateway|False\n"
	if r := queue(t, e, "c", Command{Op: "restart", Service: "noo-gateway"}); r.OK || len(acted(fr)) != 0 {
		t.Errorf("another project's container: %+v, ran %v", r, acted(fr))
	}
	r := queue(t, e, "d", Command{Op: "restart", Service: "gateway"})
	if got := acted(fr); !r.OK || !slices.Equal(got, []string{"docker restart -- " + cid("f")}) {
		t.Errorf("%+v, ran %v", r, got)
	}
}

func TestWithoutAnAnswerNothingIsRestarted(t *testing.T) {
	for name, set := range map[string]func(fr *fakeRunner){
		"no project": func(fr *fakeRunner) {
			fr.stdout["_compose_project_name"] = ""
		},
		"a project of no name": func(fr *fakeRunner) {
			fr.stdout["_compose_project_name"] = "compose-project="
		},
		"docker is silent": func(fr *fakeRunner) {
			delete(fr.stdout, "label=com.docker.compose.project=noomesh")
			fr.rc["label=com.docker.compose.project=noomesh"] = 1
		},
	} {
		e, fr := testEngine(t)
		ownContainers(fr)
		set(fr)
		r := queue(t, e, "c", Command{Op: "restart", Service: "noo-vllm"})
		if r.OK || !strings.Contains(r.Stderr, "nothing was restarted") || len(acted(fr)) != 0 {
			t.Errorf("%s: %+v, ran %v", name, r, acted(fr))
		}
	}
}

func TestARebuildArgumentIsOneOfTwoOptionsOrAServiceName(t *testing.T) {
	for _, ok := range []string{"--quick", "--no-cache", "gateway", "all", "node-agent", "1st"} {
		if !rebuildArgRe.MatchString(ok) {
			t.Errorf("%q is refused", ok)
		}
	}
	for _, no := range []string{"--no-start", "--no-pull", "--profile", "-q", "-f", ".", "../x", "a/b", "a b", "--quick=1"} {
		if rebuildArgRe.MatchString(no) {
			t.Errorf("%q is taken", no)
		}
	}
}
