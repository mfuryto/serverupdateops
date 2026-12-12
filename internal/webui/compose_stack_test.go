package webui

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/mfuryto/serverupdateops/internal/discovery"
	"github.com/mfuryto/serverupdateops/internal/registry"
)

type stackRegistry struct{ fixtureRegistry }

func (r stackRegistry) Resolve(ctx context.Context, ref registry.Reference, platform registry.Platform) (registry.Resolved, error) {
	if ref.Selector == "stable" {
		ref.Selector = "sha256:" + strings.Repeat("c", 64)
	}
	return r.fixtureRegistry.Resolve(ctx, ref, platform)
}

type stackTransport struct {
	updateFixture
	fail    string
	changes []string
}

func (f *stackTransport) InspectDocker(ctx context.Context, destination, bastion string) (discovery.DockerSnapshot, error) {
	snapshot, _ := f.updateFixture.InspectDocker(ctx, destination, bastion)
	baseline := snapshot.Containers[0]
	baseline.TrackingImage = fixtureRepository + ":stable"
	baseline.ManifestDigest = "sha256:" + strings.Repeat("e", 64)
	snapshot.Containers = nil
	for i, service := range []string{"web", "worker", "queue"} {
		container := baseline
		container.ID = strings.Repeat(string(rune('5'+i)), 64)
		container.Name = "lab-" + service + "-1"
		container.ComposeService = service
		if service == "web" {
			container.Health = ""
		}
		snapshot.Containers = append(snapshot.Containers, container)
	}
	return snapshot, nil
}

func (f *stackTransport) RunComposeTransaction(ctx context.Context, destination, bastion string, request discovery.ComposeTransaction) (discovery.ComposeRuntime, error) {
	f.changes = append(f.changes, request.Operation+":"+request.Service)
	result, err := f.updateFixture.RunComposeTransaction(ctx, destination, bastion, request)
	if request.AllowNoHealthcheck {
		result.Health = ""
	}
	if request.Operation == "apply" && request.Service == f.fail {
		result.Health = "unhealthy"
	}
	return result, err
}

func TestComposeStackVerifiesBeforeContinuing(t *testing.T) {
	for _, scenario := range []string{"verified", "old agent", "candidate drift", "roll back"} {
		t.Run(scenario, func(t *testing.T) {
			d, _ := newUpdateFixture(t)
			host, err := d.app.Host("fixture")
			if err != nil {
				t.Fatal(err)
			}
			client := &stackTransport{}
			if scenario == "roll back" {
				client.fail = "worker"
			}
			resolver := stackRegistry{}
			candidate := fixtureRepository + "@sha256:" + strings.Repeat("c", 64)
			selections := []composeStackSelection{{Container: strings.Repeat("5", 64), Image: candidate},
				{Container: strings.Repeat("6", 64), Image: candidate}, {Container: strings.Repeat("7", 64), Image: candidate}}
			if scenario == "candidate drift" {
				selections[1].Image = fixtureRepository + "@sha256:" + strings.Repeat("d", 64)
			}
			var progress []composeStackResult
			ctx := context.WithValue(t.Context(), composeProgressKey{}, func(update composeStackResult) {
				progress = append(progress, update)
			})
			result, err := d.runComposeStack(ctx, host, "lab", selections, []registry.Resolver{resolver, resolver, resolver}, client, scenario != "old agent")
			switch scenario {
			case "verified":
				if err != nil || !reflect.DeepEqual(client.changes, []string{"apply:web", "apply:worker", "apply:queue"}) ||
					result.Services[0].State != "verified" || result.Services[0].Receipt.Observation.Health != "" || result.Services[2].State != "verified" {
					t.Fatalf("stack was not verified in order: %+v, %v (%v)", result, client.changes, err)
				}
				var sawApply bool
				for _, update := range progress {
					if update.Services[0].State == "applying" && update.Services[1].State == "pending" {
						sawApply = true
					}
				}
				if len(progress) == 0 || progress[0].Services[0].State != "pending" || !sawApply {
					t.Fatalf("progress did not preserve the service stages: %+v", progress)
				}
			case "old agent":
				if !errors.Is(err, errAgentContainerProtocol) || len(client.changes) != 0 || result.Services[0].State != "blocked" {
					t.Fatalf("older agent did not block before dispatch: %+v, %v", result, err)
				}
			case "candidate drift":
				if !errors.Is(err, errAgentCandidateDrift) || len(client.changes) != 0 || result.Services[1].State != "blocked" {
					t.Fatalf("drift did not block the whole stack before dispatch: %+v, %v (%v)", result, client.changes, err)
				}
			case "roll back":
				if !errors.Is(err, errComposeStackStopped) || !reflect.DeepEqual(client.changes, []string{"apply:web", "apply:worker", "status:worker", "rollback:worker"}) ||
					result.Services[0].State != "verified" || result.Services[1].State != "rolled_back" || result.Services[2].State != "pending" {
					t.Fatalf("failed service did not stop pending services: %+v, %v (%v)", result, client.changes, err)
				}
			}
		})
	}
}

func TestComposeStackRejectsUnapprovedAndDuplicateSelections(t *testing.T) {
	d, _ := newUpdateFixture(t)
	target, err := d.app.Host("fixture")
	if err != nil {
		t.Fatal(err)
	}
	selected := composeStackSelection{Container: strings.Repeat("5", 64), Image: fixtureRepository + "@sha256:" + strings.Repeat("c", 64)}
	input := map[string]any{"target": target.PlanTarget(), "project": "lab", "services": []composeStackSelection{selected, selected}}
	postUpdate(t, d, "agent-compose-stack-update", input, http.StatusForbidden)
	input["approved"] = true
	postUpdate(t, d, "agent-compose-stack-update", input, http.StatusBadRequest)
}
