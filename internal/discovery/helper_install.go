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

// APTHelperSetup reports what the SSH account can observe without elevation.
type APTHelperSetup struct {
	Installer bool `json:"installer"`
	TrustKey  bool `json:"trust_key"`
	Helper    bool `json:"helper"`
	Policy    bool `json:"policy"`
}

const aptHelperSetupCommand = `PATH=/usr/bin:/bin
export PATH LC_ALL=C
[ "$(id -u)" -gt 0 ] || exit 1
probe() {
  if [ -f "$1" ] && [ ! -L "$1" ]; then
    if [ "$2" = file ] || [ -x "$1" ]; then
      printf 'yes\n'
      return
    fi
  fi
  printf 'no\n'
}
printf 'serverupdateops-apt-helper-setup-v1\n'
probe ` + helperbundle.InstallerPath + ` executable
probe ` + helperbundle.TrustPath + ` file
probe ` + rolloutwire.HelperPath + ` executable
probe ` + rolloutwire.PolicyPath + ` file
`

func (s SSH) InspectAPTHelperSetup(ctx context.Context, destination, bastion string) (APTHelperSetup, error) {
	output, err := s.runBounded(ctx, destination, bastion, aptHelperSetupCommand, "", 1024)
	if err != nil {
		return APTHelperSetup{}, err
	}
	return parseAPTHelperSetup(output)
}

func parseAPTHelperSetup(output string) (APTHelperSetup, error) {
	lines := strings.Split(strings.TrimSuffix(output, "\n"), "\n")
	if len(lines) != 5 || lines[0] != "serverupdateops-apt-helper-setup-v1" {
		return APTHelperSetup{}, ErrOutput
	}
	for _, value := range lines[1:] {
		if value != "yes" && value != "no" {
			return APTHelperSetup{}, ErrOutput
		}
	}
	return APTHelperSetup{
		Installer: lines[1] == "yes", TrustKey: lines[2] == "yes",
		Helper: lines[3] == "yes", Policy: lines[4] == "yes",
	}, nil
}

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
