package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"

	"github.com/mfuryto/serverupdateops/internal/local"
	"github.com/mfuryto/serverupdateops/internal/target"
)

var (
	ErrBaselineName      = errors.New("baseline name must be a valid label")
	ErrBaselineExists    = errors.New("configuration baseline already exists")
	ErrBaselineRoute     = errors.New("registered SSH route has changed since baseline capture")
	ErrBaselineMachine   = errors.New("local baseline belongs to a different machine")
	ErrBaselineMachineID = errors.New("local baseline requires a readable, valid machine identity")
	ErrBaselineTime      = errors.New("current observation is not newer than the baseline")
)

type ConfigurationBaseline struct {
	SchemaVersion int                     `json:"schema_version"`
	Name          string                  `json:"name"`
	Target        PlanTarget              `json:"target"`
	Assessment    ConfigurationAssessment `json:"assessment"`
	LocalBinding  string                  `json:"local_binding,omitempty"`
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
	baseline := ConfigurationBaseline{SchemaVersion: 1, Name: name, Target: PlanTarget{HostID: host.ID, Destination: host.Destination, Bastion: host.Bastion}, Assessment: assessment}
	return a.saveConfigurationBaseline(ctx, baseline)
}

func (a App) CaptureLocalConfigurationBaseline(ctx context.Context, name, profile string) (ConfigurationBaseline, error) {
	if !target.ValidLabel(name) {
		return ConfigurationBaseline{}, ErrBaselineName
	}
	binding, err := localBaselineBinding()
	if err != nil {
		return ConfigurationBaseline{}, err
	}
	assessment, err := AssessLocalConfiguration(profile)
	if err != nil {
		return ConfigurationBaseline{}, err
	}
	return a.saveConfigurationBaseline(ctx, ConfigurationBaseline{SchemaVersion: 1, Name: name, Assessment: assessment, LocalBinding: binding})
}

func (a App) saveConfigurationBaseline(ctx context.Context, baseline ConfigurationBaseline) (ConfigurationBaseline, error) {
	err := a.StateDir.WithLock(true, func(tx local.Tx) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if _, err := tx.Read(configurationBaselineFile(baseline.Name)); !errors.Is(err, os.ErrNotExist) {
			if err != nil {
				return err
			}
			return ErrBaselineExists
		}
		return write(tx, configurationBaselineFile(baseline.Name), baseline)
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
		if err != nil || !bytes.Equal(data, append(canonical, '\n')) || baseline.Name != name ||
			!validBaselineSource(baseline) || !validBaselineAssessment(baseline.Assessment) {
			return ConfigurationBaseline{}, ErrCorrupt
		}
		return baseline, nil
	})
}

func validBaselineSource(baseline ConfigurationBaseline) bool {
	route := baseline.Target
	switch baseline.Assessment.Source {
	case "local-proc-sys":
		return planDigestPattern.MatchString(baseline.LocalBinding) && route == (PlanTarget{}) && baseline.Assessment.HostID == ""
	case "ssh-proc-sys":
		return baseline.LocalBinding == "" && baseline.Assessment.HostID == route.HostID &&
			(Host{ID: route.HostID, Destination: route.Destination, Bastion: route.Bastion}).validate() == nil
	default:
		return false
	}
}

func localBaselineBinding() (string, error) {
	file, err := os.Open("/etc/machine-id")
	if err != nil {
		return "", ErrBaselineMachineID
	}
	defer file.Close()
	return configurationMachineBinding(file)
}

func configurationMachineBinding(input io.Reader) (string, error) {
	raw, err := io.ReadAll(io.LimitReader(input, 34))
	if err != nil {
		return "", ErrBaselineMachineID
	}
	id := strings.TrimSuffix(string(raw), "\n")
	if len(id) != 32 || id == strings.Repeat("0", 32) {
		return "", ErrBaselineMachineID
	}
	for _, r := range id {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			return "", ErrBaselineMachineID
		}
	}
	sum := sha256.Sum256([]byte("serverupdateops-local-baseline-v1\n" + id))
	return hex.EncodeToString(sum[:]), nil
}

func validBaselineAssessment(assessment ConfigurationAssessment) bool {
	if assessment.ObservedAt.IsZero() || len(assessment.Checks) != len(linuxBaselineKeys) {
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
	current, err := a.recheckConfigurationBaseline(ctx, baseline, transport)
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

func (a App) recheckConfigurationBaseline(ctx context.Context, baseline ConfigurationBaseline, transport ConfigurationInspector) (ConfigurationAssessment, error) {
	if err := ctx.Err(); err != nil {
		return ConfigurationAssessment{}, err
	}
	if baseline.LocalBinding != "" {
		binding, err := localBaselineBinding()
		if err != nil {
			return ConfigurationAssessment{}, err
		}
		if binding != baseline.LocalBinding {
			return ConfigurationAssessment{}, ErrBaselineMachine
		}
		return AssessLocalConfiguration(baseline.Assessment.Profile)
	}
	host, err := a.Host(baseline.Target.HostID)
	if err != nil {
		return ConfigurationAssessment{}, err
	}
	if host.Destination != baseline.Target.Destination || host.Bastion != baseline.Target.Bastion {
		return ConfigurationAssessment{}, ErrBaselineRoute
	}
	return assessLinuxConfiguration(ctx, host, transport)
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
