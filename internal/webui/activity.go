package webui

import (
	"cmp"
	"encoding/json"
	"net/http"
	"slices"
	"time"

	"github.com/mfuryto/serverupdateops/internal/app"
)

type activityEntry struct {
	Host       string    `json:"host_id"`
	Workload   string    `json:"workload"`
	Kind       string    `json:"kind"`
	State      string    `json:"state"`
	At         time.Time `json:"at"`
	Historical bool      `json:"historical,omitempty"`
	Reference  string    `json:"reference,omitempty"`
}

type activityReport struct {
	Operation operation       `json:"operation"`
	Entries   []activityEntry `json:"entries"`
}

func (d *dashboard) activity(w http.ResponseWriter) {
	result, err := d.readActivity()
	if err != nil {
		http.Error(w, "Saved update activity could not be read.", http.StatusInternalServerError)
		return
	}
	writeJSON(w, result)
}

func (d *dashboard) readActivity() (activityReport, error) {
	current := d.operations.current()
	// The activity view needs progress, not the full response payload of the last operation.
	current.Result = nil
	result := activityReport{Operation: current, Entries: []activityEntry{}}
	inventory, err := d.app.Inventory()
	if err != nil {
		return result, err
	}
	hosts := make(map[string]app.PlanTarget, len(inventory.Hosts))
	for _, host := range inventory.Hosts {
		target := host.PlanTarget()
		hosts[host.ID] = target
		report, err := d.readAPTAgentReport(target)
		if err != nil {
			return result, err
		}
		if report == nil {
			continue
		}
		if report.Pending || len(report.History) == 0 {
			result.Entries = append(result.Entries, activityEntry{
				Host: host.ID, Kind: "apt", Workload: "Selected packages", State: aptActivityState(*report), At: report.Finished,
			})
		}
		for _, entry := range report.History {
			result.Entries = append(result.Entries, activityEntry{
				Host: host.ID, Kind: "apt", Workload: "Selected packages", State: entry.State, At: entry.At,
			})
		}
	}
	compose, err := d.app.ComposeRollouts()
	if err != nil {
		return result, err
	}
	for _, item := range compose {
		result.Entries = append(result.Entries, activityEntry{
			Host: item.Target.HostID, Workload: item.Project + " / " + item.Service, Kind: "compose", State: item.State, At: item.UpdatedAt,
			Historical: hosts[item.Target.HostID] != item.Target, Reference: item.PlanDigest,
		})
	}
	docker, err := d.app.DockerUpdates()
	if err != nil {
		return result, err
	}
	for _, item := range docker {
		if item.State == "draft" || item.State == "approved" {
			continue
		}
		result.Entries = append(result.Entries, activityEntry{
			Host: item.Plan.Target.HostID, Workload: item.Plan.Baseline.Name, Kind: "docker", State: item.State, At: item.Plan.CreatedAt,
			Historical: hosts[item.Plan.Target.HostID] != item.Plan.Target, Reference: item.Digest,
		})
	}
	apt, err := d.app.Rollouts()
	if err != nil {
		return result, err
	}
	for _, item := range apt {
		for _, host := range item.Hosts {
			// The older rollout receipt identifies the host by name. Keep this
			// display historical; the original rollout binds its reviewed route.
			result.Entries = append(result.Entries, activityEntry{
				Host: host.Host, Workload: "Reviewed APT rollout", Kind: "apt", State: host.State, At: host.UpdatedAt, Historical: true,
			})
		}
	}
	slices.SortStableFunc(result.Entries, func(a, b activityEntry) int { return b.At.Compare(a.At) })
	slices.SortStableFunc(result.Entries, func(a, b activityEntry) int {
		return cmp.Compare(activityOrder(a.State), activityOrder(b.State))
	})
	result.Entries = result.Entries[:min(len(result.Entries), 250)]
	return result, nil
}

func aptActivityState(report aptAgentReport) string {
	if report.Pending {
		return "unknown"
	}
	var receipt struct {
		State string `json:"state"`
	}
	if json.Unmarshal(report.Receipt, &receipt) == nil && receipt.State != "" {
		return receipt.State
	}
	if report.Error != "" {
		return "failed"
	}
	return "unverified"
}

func activityOrder(state string) int {
	if state == "dispatching" || state == "unknown" {
		return 0
	}
	return 1
}
