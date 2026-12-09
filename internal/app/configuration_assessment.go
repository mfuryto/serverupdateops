package app

import (
	"context"
	"errors"
	"time"

	"github.com/mfuryto/serverupdateops/internal/discovery"
)

const LinuxBaselineProfile = "linux-baseline@1"

var ErrConfigurationProfile = errors.New("unknown or unsupported configuration profile")

type ConfigurationInspector interface {
	InspectLinuxBaseline(context.Context, string, string) (discovery.LinuxBaseline, error)
}

type ConfigurationAssessment struct {
	SchemaVersion int                  `json:"schema_version"`
	HostID        string               `json:"host_id"`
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
	evidence, err := transport.InspectLinuxBaseline(ctx, host.Destination, host.Bastion)
	if err != nil {
		return ConfigurationAssessment{}, err
	}
	result := ConfigurationAssessment{
		SchemaVersion: 1, HostID: host.ID, Profile: profile, Source: "ssh-proc-sys", ObservedAt: time.Now().UTC(),
		Checks: []ConfigurationCheck{
			{Key: "fs.protected_hardlinks", Expected: "1", Observed: evidence.ProtectedHardlinks},
			{Key: "fs.protected_symlinks", Expected: "1", Observed: evidence.ProtectedSymlinks},
			{Key: "kernel.dmesg_restrict", Expected: "1", Observed: evidence.DmesgRestrict},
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
