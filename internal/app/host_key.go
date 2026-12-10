package app

import (
	"context"

	"github.com/mfuryto/serverupdateops/internal/discovery"
)

func EffectiveHostKey(ctx context.Context, host Host, transport any) (string, error) {
	if host.HostKey != "" {
		return host.HostKey, nil
	}
	provider, ok := transport.(interface {
		KnownHostKey(context.Context, string, string) (string, error)
	})
	if !ok {
		return "", discovery.ErrKnownHostKey
	}
	return provider.KnownHostKey(ctx, host.Destination, host.Bastion)
}
