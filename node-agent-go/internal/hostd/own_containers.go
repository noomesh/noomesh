// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package hostd

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
)

// restart and rebuild act on this install's containers. The name in a request
// is only compared with what Docker lists for the install; the command that
// follows gets the container id from that list. A name that is not in it runs
// nothing.

// ownProjectScript asks the launcher's libraries for the install's compose
// project, as gpuFactsScript does. fd 3 is the answer.
const ownProjectScript = `exec 3>&1 1>&2
. scripts/lib-instance.sh || exit 1
. scripts/lib-config.sh || exit 1
load_config || :
. scripts/lib-compose.sh || exit 1
printf 'compose-project=%s\n' "$(_compose_project_name .)" >&3
`

// ownContainerFormat prints one container per line: id, names, the compose
// service (empty for a container compose did not make), and whether it is a
// one-off (`docker compose run`), which is "True" or not.
const ownContainerFormat = `{{.ID}}|{{.Names}}|{{.Label "com.docker.compose.service"}}|{{.Label "com.docker.compose.oneoff"}}`

// agentContainerLabels are what the node agent puts on the containers it
// starts: model backends, and the workloads of add-ons. Compose does not know
// them, and the gateway may ask for a restart of one.
var agentContainerLabels = []string{"noo.managed-by=node-agent-go", "noo.managed-by=agent"}

var containerIDRe = regexp.MustCompile(`^[0-9a-f]{12,64}$`)

// How long the question for the project, and each one to Docker, may take.
const ownContainerBound = 60 * time.Second

// ownProject is the install's compose project.
func (e *Engine) ownProject(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, ownContainerBound)
	defer cancel()
	rc, out := e.Runner.Capture(ctx, e.Root, "bash", "-c", ownProjectScript)
	for _, l := range strings.Split(out, "\n") {
		if p, ok := strings.CutPrefix(l, "compose-project="); ok && rc == 0 && ValidateService(p) == nil {
			return p, nil
		}
	}
	return "", fmt.Errorf("the install's compose project could not be read (exit %d)", rc)
}

// listContainers is every container with this label, running or not.
func (e *Engine) listContainers(ctx context.Context, label string) ([][]string, error) {
	ctx, cancel := context.WithTimeout(ctx, ownContainerBound)
	defer cancel()
	rc, out := e.Runner.Capture(ctx, e.Root, "docker", "ps", "-a", "--no-trunc",
		"--filter", "label="+label, "--format", ownContainerFormat)
	if rc != 0 {
		return nil, fmt.Errorf("docker did not list the install's containers (exit %d)", rc)
	}
	var list [][]string
	for _, l := range strings.Split(out, "\n") {
		if f := strings.Split(strings.TrimSpace(l), "|"); len(f) == 4 && containerIDRe.MatchString(f[0]) {
			list = append(list, f)
		}
	}
	return list, nil
}

// ownContainer is the id of the install's container that name means: the name
// of a container of the install's compose project, or of one the node agent
// started, else a compose service of the project that has one container, its
// one-offs not counted.
func (e *Engine) ownContainer(ctx context.Context, name string) (string, error) {
	project, err := e.ownProject(ctx)
	if err != nil {
		return "", err
	}
	var ofService []string
	for i, label := range append([]string{"com.docker.compose.project=" + project}, agentContainerLabels...) {
		list, err := e.listContainers(ctx, label)
		if err != nil {
			return "", err
		}
		for _, c := range list {
			if slices.Contains(strings.Split(c[1], ","), name) {
				return c[0], nil
			}
			if i == 0 && c[2] == name && c[3] != "True" {
				ofService = append(ofService, c[0])
			}
		}
	}
	switch len(ofService) {
	case 0:
		return "", fmt.Errorf("%q is not a service of this install", name)
	case 1:
		return ofService[0], nil
	}
	return "", fmt.Errorf("the service %q has %d containers: name one of them", name, len(ofService))
}
