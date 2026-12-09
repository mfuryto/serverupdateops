package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"

	"github.com/mfuryto/serverupdateops/internal/local"
	"github.com/mfuryto/serverupdateops/internal/target"
)

var (
	ErrBaselineName   = errors.New("baseline name must be a valid label")
	ErrBaselineExists = errors.New("configuration baseline already exists")
	ErrBaselineRoute  = errors.New("registered SSH route has changed since baseline capture")
	ErrBaselineTime   = errors.New("current observation is not newer than the baseline")
)

type ConfigurationBaseline struct {
	SchemaVersion int                     `json:"schema_version"`
	Name          string                  `json:"name"`
	Target        PlanTarget              `json:"target"`
	Assessment    ConfigurationAssessment `json:"assessment"`
}

type ConfigurationComparison struct {
	SchemaVersion int                     `json:"schema_version"`
	Baseline      ConfigurationBaseline   `json:"baseline"`
	Current       ConfigurationAssessment `json:"current"`
	Changes       []ConfigurationChange   `json:"changes"`
}

type ConfigurationChange struct {
	Key    string `json:"key"`
	Result string `json:"result"`
}

type ConfigurationVerification struct {
	ConfigurationComparison
	Result   string                `json:"verification_result"`
	Findings []ConfigurationChange `json:"verification_findings"`
}

func (a App) CaptureConfigurationBaseline(ctx context.Context, name, id, profile string, transport ConfigurationInspector) (ConfigurationBaseline, error) {
	if !target.ValidLabel(name) {
		return ConfigurationBaseline{}, ErrBaselineName
	}
	if profile != LinuxBaselineProfile {
		return ConfigurationBaseline{}, ErrConfigurationProfile
	}
	host, err := a.Host(id)
	if err != nil {
		return ConfigurationBaseline{}, err
	}
	assessment, err := assessLinuxConfiguration(ctx, host, transport)
	if err != nil {
		return ConfigurationBaseline{}, err
	}
	baseline := ConfigurationBaseline{1, name, PlanTarget{HostID: host.ID, Destination: host.Destination, Bastion: host.Bastion}, assessment}
	err = a.StateDir.WithLock(true, func(tx local.Tx) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if _, err := tx.Read(configurationBaselineFile(name)); !errors.Is(err, os.ErrNotExist) {
			if err != nil {
				return err
			}
			return ErrBaselineExists
		}
		return write(tx, configurationBaselineFile(name), baseline)
	})
	return baseline, err
}

func (a App) ConfigurationBaseline(name string) (ConfigurationBaseline, error) {
	if !target.ValidLabel(name) {
		return ConfigurationBaseline{}, ErrBaselineName
	}
	return readDocument(a.StateDir, configurationBaselineFile(name), func(data []byte) (ConfigurationBaseline, error) {
		var baseline ConfigurationBaseline
		if json.Unmarshal(data, &baseline) != nil {
			return ConfigurationBaseline{}, ErrCorrupt
		}
		if baseline.SchemaVersion != 1 || baseline.Assessment.SchemaVersion != 1 || baseline.Assessment.Profile != LinuxBaselineProfile {
			return ConfigurationBaseline{}, ErrVersion
		}
		canonical, err := json.MarshalIndent(baseline, "", "  ")
		route := baseline.Target
		if err != nil || !bytes.Equal(data, append(canonical, '\n')) || baseline.Name != name ||
			(Host{ID: route.HostID, Destination: route.Destination, Bastion: route.Bastion}).validate() != nil ||
			baseline.Assessment.HostID != route.HostID || !validBaselineAssessment(baseline.Assessment) {
			return ConfigurationBaseline{}, ErrCorrupt
		}
		return baseline, nil
	})
}

func validBaselineAssessment(assessment ConfigurationAssessment) bool {
	if assessment.Source != "ssh-proc-sys" || assessment.ObservedAt.IsZero() || len(assessment.Checks) != len(linuxBaselineKeys) {
		return false
	}
	for i, check := range assessment.Checks {
		if check.Key != linuxBaselineKeys[i] || check.Expected != "1" {
			return false
		}
		switch check.Result {
		case "pass":
			if check.Observed != "1" {
				return false
			}
		case "fail":
			if check.Observed != "0" {
				return false
			}
		case "missing", "permission_denied", "unavailable":
			if check.Observed != "" {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func (a App) CompareConfigurationBaseline(ctx context.Context, name string, transport ConfigurationInspector) (ConfigurationComparison, error) {
	baseline, err := a.ConfigurationBaseline(name)
	if err != nil {
		return ConfigurationComparison{}, err
	}
	host, err := a.Host(baseline.Target.HostID)
	if err != nil {
		return ConfigurationComparison{}, err
	}
	if host.Destination != baseline.Target.Destination || host.Bastion != baseline.Target.Bastion {
		return ConfigurationComparison{}, ErrBaselineRoute
	}
	current, err := assessLinuxConfiguration(ctx, host, transport)
	if err != nil {
		return ConfigurationComparison{}, err
	}
	if !current.ObservedAt.After(baseline.Assessment.ObservedAt) {
		return ConfigurationComparison{}, ErrBaselineTime
	}
	result := ConfigurationComparison{1, baseline, current, make([]ConfigurationChange, 0, len(current.Checks))}
	for i, check := range current.Checks {
		before := baseline.Assessment.Checks[i]
		status := "unchanged"
		switch {
		case before.Observed == "" || check.Observed == "":
			status = "insufficient_evidence"
		case before.Observed != check.Observed:
			status = "changed"
		}
		result.Changes = append(result.Changes, ConfigurationChange{check.Key, status})
	}
	return result, nil
}

func (a App) VerifyConfigurationRemediation(ctx context.Context, name string, transport ConfigurationInspector) (ConfigurationVerification, error) {
	comparison, err := a.CompareConfigurationBaseline(ctx, name, transport)
	if err != nil {
		return ConfigurationVerification{}, err
	}
	result := ConfigurationVerification{ConfigurationComparison: comparison, Result: "no_prior_failures", Findings: []ConfigurationChange{}}
	for i, before := range comparison.Baseline.Assessment.Checks {
		if before.Result != "fail" {
			continue
		}
		status := "insufficient_evidence"
		switch comparison.Current.Checks[i].Result {
		case "pass":
			status = "verified_remediated"
		case "fail":
			status = "still_failing"
		}
		result.Findings = append(result.Findings, ConfigurationChange{before.Key, status})
		switch {
		case status == "still_failing":
			result.Result = "remediation_failed"
		case status == "insufficient_evidence" && result.Result != "remediation_failed":
			result.Result = "verification_incomplete"
		case result.Result == "no_prior_failures":
			result.Result = "verified_remediated"
		}
	}
	return result, nil
}

func configurationBaselineFile(name string) string { return "configuration-baseline-" + name + ".json" }
