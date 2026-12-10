package discovery

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"

	"github.com/mfuryto/serverupdateops/internal/rolloutwire"
)

var ErrAPTPolicy = errors.New("the target APT rollout policy could not be interpreted")

const aptPolicyCommand = `PATH=/usr/bin:/bin
export PATH LC_ALL=C
[ "$(id -u)" -gt 0 ] || exit 1
printf 'serverupdateops-apt-policy-v1\n'
[ -x ` + rolloutwire.HelperPath + ` ] || exit 0
for dir in / /etc /etc/serverupdateops; do
  [ "$(find "$dir" -maxdepth 0 -type d -uid 0 ! -perm /022 -print 2>/dev/null)" = "$dir" ] || exit 0
done
policy=` + rolloutwire.PolicyPath + `
[ "$(find "$policy" -maxdepth 0 -type f -uid 0 ! -perm /022 -links 1 -readable -print 2>/dev/null)" = "$policy" ] || exit 0
exec head -c 16385 -- "$policy"
`

func (s SSH) ReadAPTPolicy(ctx context.Context, destination, bastion string) (rolloutwire.Policy, error) {
	output, err := s.runBounded(ctx, destination, bastion, aptPolicyCommand, "", 17<<10)
	if err != nil {
		return rolloutwire.Policy{}, err
	}
	body, ok := strings.CutPrefix(output, "serverupdateops-apt-policy-v1\n")
	if !ok || len(body) > 16<<10 {
		return rolloutwire.Policy{}, ErrAPTPolicy
	}
	if body == "" {
		return rolloutwire.Policy{}, nil
	}
	var policy rolloutwire.Policy
	decoder := json.NewDecoder(strings.NewReader(body))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&policy) != nil || decoder.Decode(new(any)) != io.EOF || !policy.Valid() {
		return rolloutwire.Policy{}, ErrAPTPolicy
	}
	return policy, nil
}
