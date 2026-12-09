package app

import (
	"context"
	"errors"
	"time"

	"github.com/mfuryto/serverupdateops/internal/discovery"
)

const LinuxBaselineProfile = "linux-baseline@1"

var ErrConfigurationProfile = errors.New("unknown or unsupported configuration profile")

var linuxBaselineKeys = [...]string{"fs.protected_hardlinks", "fs.protected_symlinks", "kernel.dmesg_restrict"}

type ConfigurationInspector interface {
	InspectLinuxBaseline(context.Context, string, string) (discovery.LinuxBaseline, error)
}

type ConfigurationAssessment struct {
	SchemaVersion int                  `json:"schema_version"`
	HostID        string               `json:"host_id,omitempty"`
	Profile       string               `json:"profile"`
	Source        string               `json:"source"`
	ObservedAt    time.Time            `json:"observed_at"`
	Checks        []ConfigurationCheck `json:"checks"`
}

type ConfigurationCheck struct {
	Key      string `json:"key"`
	Expected string `json:"expected"`
	Observed string `json:"observed,omitempty"`
	Result   string `json:"result"`
}

func (a App) AssessConfiguration(ctx context.Context, id, profile string, transport ConfigurationInspector) (ConfigurationAssessment, error) {
	if profile != LinuxBaselineProfile {
		return ConfigurationAssessment{}, ErrConfigurationProfile
	}
	host, err := a.Host(id)
	if err != nil {
		return ConfigurationAssessment{}, err
	}
	return assessLinuxConfiguration(ctx, host, transport)
}

func assessLinuxConfiguration(ctx context.Context, host Host, transport ConfigurationInspector) (ConfigurationAssessment, error) {
	evidence, err := transport.InspectLinuxBaseline(ctx, host.Destination, host.Bastion)
	if err != nil {
		return ConfigurationAssessment{}, err
	}
	return evaluateLinuxConfiguration(host.ID, "ssh-proc-sys", evidence)
}

// AssessLocalConfiguration evaluates the versioned profile on the current host.
func AssessLocalConfiguration(profile string) (ConfigurationAssessment, error) {
	if profile != LinuxBaselineProfile {
		return ConfigurationAssessment{}, ErrConfigurationProfile
	}
	evidence, err := discovery.InspectLocalLinuxBaseline()
	if err != nil {
		return ConfigurationAssessment{}, err
	}
	return evaluateLinuxConfiguration("", "local-proc-sys", evidence)
}

func evaluateLinuxConfiguration(id, source string, evidence discovery.LinuxBaseline) (ConfigurationAssessment, error) {
	result := ConfigurationAssessment{
		SchemaVersion: 1, HostID: id, Profile: LinuxBaselineProfile, Source: source, ObservedAt: time.Now().UTC(),
		Checks: []ConfigurationCheck{
			{Key: linuxBaselineKeys[0], Expected: "1", Observed: evidence.ProtectedHardlinks},
			{Key: linuxBaselineKeys[1], Expected: "1", Observed: evidence.ProtectedSymlinks},
			{Key: linuxBaselineKeys[2], Expected: "1", Observed: evidence.DmesgRestrict},
		},
	}
	for i := range result.Checks {
		check := &result.Checks[i]
		switch check.Observed {
		case check.Expected:
			check.Result = "pass"
		case "0":
			check.Result = "fail"
		case "missing", "permission_denied", "unavailable":
			check.Result, check.Observed = check.Observed, ""
		default:
			return ConfigurationAssessment{}, discovery.ErrConfigurationEvidence
		}
	}
	return result, nil
}
