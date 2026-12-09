package discovery

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/mfuryto/serverupdateops/internal/rolloutwire"
)

type PinnedAPT interface {
	AssessAPT(context.Context, string, string, string) (APTAssessment, error)
	SimulateAPTUpgrade(context.Context, string, string, APTRemoteUpgrade) error
	RunAPTTransaction(context.Context, string, string, rolloutwire.Request) (rolloutwire.Result, error)
}

func (s SSH) PinHostKey(key string) (PinnedAPT, error) {
	if err := rolloutwire.ValidateHostKey(key); err != nil {
		return nil, err
	}
	s.hostKey = key
	return s, nil
}

func (s SSH) RunAPTTransaction(ctx context.Context, destination, bastion string, request rolloutwire.Request) (rolloutwire.Result, error) {
	if s.hostKey == "" || !request.Valid() {
		return rolloutwire.Result{}, errors.New("invalid or unpinned APT transaction request")
	}
	data, err := json.Marshal(request)
	if err != nil {
		return rolloutwire.Result{}, err
	}
	if request.Operation == "apply" {
		s.timeout = 8 * time.Minute
	}
	output, err := s.run(ctx, destination, bastion, "exec /usr/bin/sudo -n -- "+rolloutwire.HelperPath, string(data)+"\n")
	if err != nil {
		return rolloutwire.Result{}, err
	}
	var result rolloutwire.Result
	if json.Unmarshal([]byte(output), &result) != nil || !result.Valid(request.Plan) {
		return rolloutwire.Result{}, ErrTransport
	}
	return result, nil
}
