package webui

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"time"

	"github.com/mfuryto/serverupdateops/internal/agentwire"
	"github.com/mfuryto/serverupdateops/internal/app"
	"github.com/mfuryto/serverupdateops/internal/discovery"
	"github.com/mfuryto/serverupdateops/internal/local"
)

type aptUpdatesReport struct {
	Target app.PlanTarget `json:"target"`
	At     time.Time      `json:"observed_at"`
	discovery.APTUpdatesSnapshot
}

type aptUpdateReader interface {
	ListAPTUpdates(context.Context, string, string) (discovery.APTUpdatesSnapshot, error)
}

func readAPTUpdates(ctx context.Context, target app.PlanTarget, transport aptUpdateReader) (aptUpdatesReport, error) {
	updates, err := transport.ListAPTUpdates(ctx, target.Destination, target.Bastion)
	if err != nil {
		return aptUpdatesReport{}, err
	}
	return aptUpdatesReport{target, time.Now().UTC(), updates}, nil
}

type aptAgentReport struct {
	Target       app.PlanTarget           `json:"target"`
	Action       string                   `json:"action"`
	Finished     time.Time                `json:"finished_at"`
	Receipt      json.RawMessage          `json:"receipt,omitempty"`
	Error        string                   `json:"error,omitempty"`
	Updates      *aptUpdatesReport        `json:"updates,omitempty"`
	CheckError   string                   `json:"check_error,omitempty"`
	LastVerified *aptAgentVerification    `json:"last_verified,omitempty"`
	Advisory     *aptAdvisoryVerification `json:"advisory_verification,omitempty"`
	AdvisoryFix  bool                     `json:"advisory_fix,omitempty"`
	FixReview    *aptFixIntent            `json:"fix_review,omitempty"`
	Requested    []agentwire.APTSelection `json:"requested,omitempty"`
}

type aptFixIntent struct {
	Finding app.APTFixRequest `json:"finding"`
	Check   app.APTFixCheck   `json:"check"`
}

type aptAdvisoryVerification struct {
	Advisory string `json:"advisory"`
	Status   string `json:"status"`
	Version  string `json:"installed_version,omitempty"`
}

type aptAgentVerification struct {
	At      time.Time       `json:"verified_at"`
	Receipt json.RawMessage `json:"receipt"`
}

type aptAgentClient interface {
	aptUpdateReader
	Call(context.Context, string, any, any) error
}

const maxAPTAgentReportSize = 2 * agentwire.MaxMessage

func (d *dashboard) runAgentAPT(ctx context.Context, target app.PlanTarget, client aptAgentClient, action string) (aptAgentReport, error) {
	return d.recordAgentAPT(ctx, target, client, action, action, nil)
}

func (d *dashboard) recordAgentAPT(ctx context.Context, target app.PlanTarget, client aptAgentClient, action, command string, input any) (aptAgentReport, error) {
	return d.recordAgentAPTWithVerification(ctx, target, client, action, command, input, nil, nil, nil)
}

func (d *dashboard) recordAgentAPTWithVerification(ctx context.Context, target app.PlanTarget, client aptAgentClient, action, command string, input any, requested []agentwire.APTSelection, fix *aptFixIntent, verify func() aptAdvisoryVerification) (aptAgentReport, error) {
	report := aptAgentReport{Target: target, Action: action, AdvisoryFix: fix != nil, FixReview: fix, Requested: requested}
	err := client.Call(ctx, command, input, &report.Receipt)
	report.Finished = time.Now().UTC()
	if err != nil {
		report.Error = updateError(err)
	} else if verify != nil {
		verification := verify()
		report.Advisory = &verification
	}
	reportAPTProgress(ctx, target, "reloading")
	updates, checkErr := readAPTUpdates(ctx, target, client)
	if checkErr != nil {
		report.CheckError = updateError(checkErr)
	} else {
		report.Updates = &updates
	}
	if action != "apt-upgrade" {
		return report, err
	}
	saveErr := d.app.StateDir.WithLock(true, func(tx local.Tx) error {
		file := "agent-apt-" + target.StorageKey() + ".json"
		previous, readErr := tx.ReadLimit(file, maxAPTAgentReportSize)
		if readErr == nil {
			var stored aptAgentReport
			if err := json.Unmarshal(previous, &stored); err != nil {
				return err
			}
			if stored.Target == target {
				if stored.Finished.After(report.Finished) {
					return nil
				}
				report.LastVerified = stored.LastVerified
			}
		} else if !errors.Is(readErr, os.ErrNotExist) {
			return readErr
		}
		var outcome struct {
			State    string            `json:"state"`
			Packages []json.RawMessage `json:"packages"`
		}
		if err == nil && json.Unmarshal(report.Receipt, &outcome) == nil && len(outcome.Packages) > 0 &&
			(outcome.State == "verified" || outcome.State == "packages_verified_with_new_failed_services") {
			report.LastVerified = &aptAgentVerification{report.Finished, report.Receipt}
		}
		data, err := json.Marshal(report)
		if err != nil {
			return err
		}
		return tx.ReplaceLimit(file, data, maxAPTAgentReportSize)
	})
	if err == nil && saveErr != nil {
		err = errAPTAgentReport
	}
	return report, err
}

var errAPTAgentReport = errors.New("The APT result could not be saved in local history.")

func (d *dashboard) aptAgentReport(w http.ResponseWriter, r *http.Request) {
	var target app.PlanTarget
	if !readJSON(w, r, 2048, &target) {
		return
	}
	if _, err := d.reviewedMaintenanceHost(target); err != nil {
		http.Error(w, updateError(err), http.StatusConflict)
		return
	}
	report, err := d.readAPTAgentReport(target)
	if err != nil {
		http.Error(w, "The last APT result could not be read.", http.StatusInternalServerError)
		return
	}
	writeJSON(w, report)
}

func (d *dashboard) readAPTAgentReport(target app.PlanTarget) (*aptAgentReport, error) {
	var report *aptAgentReport
	err := d.app.StateDir.WithLock(false, func(tx local.Tx) error {
		data, err := tx.ReadLimit("agent-apt-"+target.StorageKey()+".json", maxAPTAgentReportSize)
		if err != nil {
			return err
		}
		var stored aptAgentReport
		if err := json.Unmarshal(data, &stored); err != nil {
			return err
		}
		if stored.Target == target {
			report = &stored
		}
		return nil
	})
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, local.ErrStoreAbsent) {
		return nil, nil
	}
	return report, err
}

var errAPTDependencyReview = errors.New("The dependency review changed. Recheck the package updates before approving them")

func (d *dashboard) reviewedAPTGroup(target app.PlanTarget, finished time.Time, advisoryFix bool) (*aptAgentReport, agentwire.APTGroup, error) {
	report, err := d.readAPTAgentReport(target)
	if err != nil || report == nil || !report.Finished.Equal(finished) || report.AdvisoryFix != advisoryFix ||
		(advisoryFix && report.FixReview == nil) {
		return nil, agentwire.APTGroup{}, errAPTDependencyReview
	}
	var receipt struct {
		State           string `json:"state"`
		OverridePhasing bool   `json:"override_phasing"`
		Scope           *struct {
			Selected, Additional []agentwire.APTSelection
			NewDependencies      []agentwire.APTSelection `json:"new_dependencies"`
			PlanChanged          bool                     `json:"plan_changed"`
		}
	}
	if json.Unmarshal(report.Receipt, &receipt) != nil || receipt.State != "blocked_scope" ||
		receipt.Scope == nil || receipt.Scope.PlanChanged || len(receipt.Scope.Selected) == 0 {
		return nil, agentwire.APTGroup{}, errAPTDependencyReview
	}
	group := agentwire.APTGroup{Selected: receipt.Scope.Selected, Additional: receipt.Scope.Additional,
		NewDependencies: receipt.Scope.NewDependencies, OverridePhasing: receipt.OverridePhasing, Reviewed: true}
	// A previous dependency approval may need to be renewed even when the
	// next simulation removes every previously listed new dependency.
	return report, group, nil
}

func (d *dashboard) prepareAPTUpdates(w http.ResponseWriter, r *http.Request, passwords *operationPasswords) (updateAction, bool) {
	input := struct {
		*operationPasswords
		Target app.PlanTarget `json:"target"`
	}{operationPasswords: passwords}
	if !readOperationJSON(w, r, 2048, &input) {
		return nil, false
	}
	transport, ok := d.transport.(aptUpdateReader)
	if !ok {
		http.Error(w, "APT update listing is unavailable.", http.StatusServiceUnavailable)
		return nil, false
	}
	return func(ctx context.Context) (any, error) {
		host, err := d.app.Host(input.Target.HostID)
		if err != nil {
			return nil, err
		}
		if host.PlanTarget() != input.Target {
			return nil, app.ErrHostEdited
		}
		report, err := readAPTUpdates(ctx, input.Target, transport)
		if err != nil {
			return nil, err
		}
		return report, nil
	}, true
}

func (d *dashboard) prepareAPTFix(w http.ResponseWriter, r *http.Request, action string, passwords *operationPasswords) (updateAction, bool) {
	input := struct {
		*operationPasswords
		Finding      app.APTFixRequest  `json:"finding"`
		SecurityOnly bool               `json:"security_only"`
		Reviewed     app.APTFixCheck    `json:"reviewed,omitempty"`
		Execution    *app.ExecutionSpec `json:"execution,omitempty"`
		UsePolicy    bool               `json:"use_policy,omitempty"`
	}{operationPasswords: passwords}
	if !readOperationJSON(w, r, 4096, &input) {
		return nil, false
	}
	if input.UsePolicy && (action != "apt-fix-plan" || input.Execution != nil) {
		http.Error(w, "Choose assisted planning or explicit execution fields.", http.StatusBadRequest)
		return nil, false
	}
	transport, ok := d.transport.(app.APTFixTransport)
	if !ok {
		http.Error(w, "APT fix checks are unavailable.", http.StatusServiceUnavailable)
		return nil, false
	}
	return func(ctx context.Context) (any, error) {
		if action == "apt-fix-plan" {
			if input.UsePolicy {
				return d.app.CreateAssistedAPTFixPlan(ctx, input.Finding, input.Reviewed, input.SecurityOnly, transport)
			}
			return d.app.CreateAPTFixPlan(ctx, input.Finding, input.Reviewed, input.SecurityOnly, input.Execution, transport)
		}
		check, err := d.app.CheckAPTFix(ctx, input.Finding, input.SecurityOnly, transport)
		if err != nil {
			return nil, err
		}
		return struct {
			Finding      app.APTFixRequest `json:"finding"`
			SecurityOnly bool              `json:"security_only"`
			Check        app.APTFixCheck   `json:"check"`
		}{input.Finding, input.SecurityOnly, check}, nil
	}, true
}
