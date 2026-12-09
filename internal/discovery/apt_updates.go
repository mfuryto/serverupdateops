package discovery

import (
	"context"
	"errors"
	"regexp"
	"strings"

	"github.com/mfuryto/serverupdateops/internal/intelligence"
)

const updatesCommand = `PATH=/usr/bin:/bin
export PATH LC_ALL=C
unset APT_CONFIG
[ "$(id -u)" -gt 0 ] || exit 1
exec apt -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache= -o APT::Color=0 list --upgradable
`

var (
	ErrAPTUpdates = errors.New("the cached APT update list could not be interpreted")
	updateLine    = regexp.MustCompile(`^([a-z0-9][a-z0-9+.-]{1,127})/[^[:space:]]+ ([^[:space:]]+) ([a-z0-9][a-z0-9-]{0,31}) \[upgradable from: ([^[:space:]\]]+)\]$`)
)

type APTUpdate struct {
	Package      string `json:"package"`
	Architecture string `json:"architecture"`
	Installed    string `json:"installed"`
	Candidate    string `json:"candidate"`
}

func (s SSH) ListAPTUpdates(ctx context.Context, destination, bastion string) ([]APTUpdate, error) {
	output, err := s.runBounded(ctx, destination, bastion, updatesCommand, "", 512<<10)
	if err != nil {
		return nil, err
	}
	return parseAPTUpdates(output)
}

func parseAPTUpdates(output string) ([]APTUpdate, error) {
	output, ok := strings.CutPrefix(output, "Listing...\n")
	if !ok {
		return nil, ErrAPTUpdates
	}
	updates := []APTUpdate{}
	seen := map[[2]string]bool{}
	for row := range strings.SplitSeq(strings.TrimRight(output, "\n"), "\n") {
		if row == "" && len(updates) == 0 {
			continue
		}
		match := updateLine.FindStringSubmatch(row)
		if match == nil || !intelligence.ValidVersion(match[2]) || !intelligence.ValidVersion(match[4]) ||
			intelligence.CompareVersions(match[2], match[4]) <= 0 {
			return nil, ErrAPTUpdates
		}
		key := [2]string{match[1], match[3]}
		if seen[key] {
			return nil, ErrAPTUpdates
		}
		seen[key] = true
		updates = append(updates, APTUpdate{match[1], match[3], match[4], match[2]})
	}
	return updates, nil
}
