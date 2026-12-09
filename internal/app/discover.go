package app

import (
	"context"
	"time"

	"github.com/mfuryto/serverupdateops/internal/discovery"
)

type HostDiscovery struct {
	SchemaVersion int             `json:"schema_version"`
	HostID        string          `json:"host_id"`
	Source        string          `json:"source"`
	ObservedAt    time.Time       `json:"observed_at"`
	Facts         discovery.Facts `json:"facts"`
}

type Discoverer interface {
	Discover(context.Context, string, string) (discovery.Facts, error)
}

func (a App) DiscoverHost(ctx context.Context, id string, transport Discoverer) (HostDiscovery, error) {
	host, err := a.Host(id)
	if err != nil {
		return HostDiscovery{}, err
	}
	facts, err := transport.Discover(ctx, host.Destination, host.Bastion)
	if err != nil {
		return HostDiscovery{}, err
	}
	return HostDiscovery{
		SchemaVersion: SchemaVersion, HostID: host.ID, Source: "ssh", ObservedAt: time.Now().UTC(), Facts: facts,
	}, nil
}
