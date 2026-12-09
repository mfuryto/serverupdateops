package discovery

import (
	"context"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/mfuryto/serverupdateops/internal/intelligence"
)

const updatesCommand = `PATH=/usr/bin:/bin
export PATH LC_ALL=C
unset APT_CONFIG
[ "$(id -u)" -gt 0 ] || exit 1
printf 'serverupdateops-apt-updates-v1\n'
uname -n
if indexes=$(apt-get indextargets --format '$(FILENAME)' 'Identifier: Packages' 2>/dev/null); then
  printf '%s\n' "$indexes" |
  while IFS= read -r index; do
    [ -n "$index" ] || continue
    for file in "$index" "$index".lz4 "$index".gz "$index".xz "$index".zst "$index".bz2 "$index".lzma; do
      if [ -f "$file" ]; then stat -c '%Y' -- "$file"; break; fi
    done
  done | awk '$1 ~ /^[0-9]+$/ { count++; if ($1 > latest) latest=$1 }
             END { printf "%d|%s\n", count, (latest == "" ? "" : latest) }'
else
  printf 'unknown|\n'
fi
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

type APTUpdatesSnapshot struct {
	RemoteHostname string      `json:"remote_hostname,omitempty"`
	IndexCount     *int        `json:"index_count,omitempty"`
	NewestIndex    *time.Time  `json:"newest_index,omitempty"`
	Updates        []APTUpdate `json:"updates"`
}

func (s SSH) ListAPTUpdates(ctx context.Context, destination, bastion string) (APTUpdatesSnapshot, error) {
	output, err := s.runBounded(ctx, destination, bastion, updatesCommand, "", 512<<10)
	if err != nil {
		return APTUpdatesSnapshot{}, err
	}
	return parseAPTUpdatesSnapshot(output)
}

var aptHostname = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,254}$`)

func parseAPTUpdatesSnapshot(output string) (APTUpdatesSnapshot, error) {
	lines := strings.SplitN(output, "\n", 4)
	if len(lines) != 4 || lines[0] != "serverupdateops-apt-updates-v1" {
		return APTUpdatesSnapshot{}, ErrAPTUpdates
	}
	var snapshot APTUpdatesSnapshot
	if aptHostname.MatchString(lines[1]) {
		snapshot.RemoteHostname = lines[1]
	}
	count, newest, ok := strings.Cut(lines[2], "|")
	if !ok {
		return APTUpdatesSnapshot{}, ErrAPTUpdates
	}
	if count != "unknown" {
		n, err := strconv.Atoi(count)
		if err != nil || n < 0 || n > 65536 {
			return APTUpdatesSnapshot{}, ErrAPTUpdates
		}
		snapshot.IndexCount = &n
		if n > 0 {
			seconds, err := strconv.ParseInt(newest, 10, 64)
			if err != nil || seconds <= 0 || seconds > 253402300799 {
				return APTUpdatesSnapshot{}, ErrAPTUpdates
			}
			timestamp := time.Unix(seconds, 0).UTC()
			snapshot.NewestIndex = &timestamp
		}
	}
	var err error
	snapshot.Updates, err = parseAPTUpdates(lines[3])
	return snapshot, err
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
