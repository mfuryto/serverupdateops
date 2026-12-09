package app

import (
	"context"
	"time"

	"github.com/mfuryto/serverupdateops/internal/discovery"
)

type APTAssessor interface {
	AssessAPT(context.Context, string, string, string) (discovery.APTAssessment, error)
}

type HostAPTAssessment struct {
	SchemaVersion int                     `json:"schema_version"`
	HostID        string                  `json:"host_id"`
	Source        string                  `json:"source"`
	ObservedAt    time.Time               `json:"observed_at"`
	Assessment    discovery.APTAssessment `json:"assessment"`
}

func (a App) AssessAPT(ctx context.Context, id, selector string, transport APTAssessor) (HostAPTAssessment, error) {
	if err := discovery.ValidatePackage(selector); err != nil {
		return HostAPTAssessment{}, err
	}
	host, err := a.Host(id)
	if err != nil {
		return HostAPTAssessment{}, err
	}
	assessment, err := transport.AssessAPT(ctx, host.Destination, host.Bastion, selector)
	if err != nil {
		return HostAPTAssessment{}, err
	}
	return HostAPTAssessment{
		SchemaVersion: SchemaVersion, HostID: host.ID, Source: "dpkg-and-cached-apt-policy",
		ObservedAt: time.Now().UTC(), Assessment: assessment,
	}, nil
}
