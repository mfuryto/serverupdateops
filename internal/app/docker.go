package app

import (
	"context"
	"time"

	"github.com/mfuryto/serverupdateops/internal/discovery"
)

type DockerInspector interface {
	InspectDocker(context.Context, string, string) (discovery.DockerSnapshot, error)
}

type HostDockerInventory struct {
	SchemaVersion int                      `json:"schema_version"`
	HostID        string                   `json:"host_id"`
	Source        string                   `json:"source"`
	ObservedAt    time.Time                `json:"observed_at"`
	Inventory     discovery.DockerSnapshot `json:"inventory"`
}

func (a App) DockerInventory(ctx context.Context, id string, transport DockerInspector) (HostDockerInventory, error) {
	host, err := a.Host(id)
	if err != nil {
		return HostDockerInventory{}, err
	}
	snapshot, err := transport.InspectDocker(ctx, host.Destination, host.Bastion)
	if err != nil {
		return HostDockerInventory{}, err
	}
	return HostDockerInventory{
		SchemaVersion: SchemaVersion, HostID: host.ID, Source: "docker-local-daemon",
		ObservedAt: time.Now().UTC(), Inventory: snapshot,
	}, nil
}
