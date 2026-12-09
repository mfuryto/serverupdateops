package discovery

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/mfuryto/serverupdateops/internal/helperbundle"
	"github.com/mfuryto/serverupdateops/internal/rolloutwire"
)

var ErrHelperInstall = errors.New("helper installation was not verified; check the installer enrollment, signing key, sequence and transaction state")

func (s SSH) InstallAPTHelper(ctx context.Context, destination, bastion, key string, bundle helperbundle.Bundle) (helperbundle.Result, error) {
	if rolloutwire.ValidateHostKey(key) != nil || !bundle.Valid() {
		return helperbundle.Result{}, helperbundle.ErrBundle
	}
	data, err := json.Marshal(bundle)
	if err != nil {
		return helperbundle.Result{}, err
	}
	s.hostKey = key
	s.timeout = 2 * time.Minute
	output, err := s.runPrivileged(ctx, destination, bastion, helperbundle.InstallerPath, string(data))
	if err != nil {
		return helperbundle.Result{}, errors.Join(ErrHelperInstall, err)
	}
	var result helperbundle.Result
	if json.Unmarshal([]byte(output), &result) != nil || result.Sequence != bundle.Sequence || result.Digest != bundle.Digest {
		return helperbundle.Result{}, ErrHelperInstall
	}
	s.timeout = 0
	output, err = s.run(ctx, destination, bastion, "exec /usr/bin/sha256sum -- "+rolloutwire.HelperPath, "")
	observed, _, _ := strings.Cut(output, " ")
	if err != nil || observed != result.Digest {
		return helperbundle.Result{}, ErrHelperInstall
	}
	return result, nil
}
