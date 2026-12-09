package discovery

import (
	"context"
	"errors"
	"strings"

	"github.com/mfuryto/serverupdateops/internal/intelligence"
	"github.com/mfuryto/serverupdateops/internal/rolloutwire"
)

var ErrAPTCandidate = errors.New("the exact candidate's source and archive checksum could not be established from cached APT metadata")

const candidateCommand = `PATH=/usr/bin:/bin
export PATH LC_ALL=C
unset APT_CONFIG
[ "$(id -u)" -gt 0 ] || exit 1
set -e
IFS= read -r selector
IFS= read -r version
case "$selector" in ''|-*|*[!a-z0-9.+:-]*) exit 1;; esac
case "$version" in ''|*[!A-Za-z0-9.+:~_-]*) exit 1;; esac
metadata=$(apt-cache -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache= show -- "$selector=$version")
printf '%s\n' "$metadata" |
  awk '/^(Package|Architecture|Version|Source|SHA256): / || /^$/ {print}'
`

type APTCandidate struct {
	Source        string `json:"source"`
	SourceVersion string `json:"source_version"`
	SHA256        string `json:"sha256"`
}

func (s SSH) APTCandidate(ctx context.Context, destination, bastion, selector, version, architecture string) (APTCandidate, error) {
	if ValidatePackage(selector) != nil || !intelligence.ValidVersion(version) || !architectureName.MatchString(architecture) {
		return APTCandidate{}, ErrAPTCandidate
	}
	output, err := s.run(ctx, destination, bastion, candidateCommand, selector+"\n"+version+"\n")
	if err != nil {
		return APTCandidate{}, err
	}
	name, _, _ := strings.Cut(selector, ":")
	return parseAPTCandidate(output, name, version, architecture)
}

func parseAPTCandidate(output, name, version, architecture string) (APTCandidate, error) {
	var result APTCandidate
	for stanza := range strings.SplitSeq(strings.TrimRight(output, "\n"), "\n\n") {
		fields := map[string]string{}
		for line := range strings.SplitSeq(stanza, "\n") {
			key, value, ok := strings.Cut(line, ": ")
			if _, duplicate := fields[key]; !ok || duplicate {
				return APTCandidate{}, ErrAPTCandidate
			}
			fields[key] = value
		}
		if fields["Package"] != name || fields["Version"] != version || fields["Architecture"] != architecture {
			return APTCandidate{}, ErrAPTCandidate
		}
		entry := APTCandidate{Source: name, SourceVersion: version, SHA256: fields["SHA256"]}
		if field, exists := fields["Source"]; exists {
			source, sourceVersion, explicit := strings.Cut(field, " (")
			entry.Source = source
			if explicit {
				value, ok := strings.CutSuffix(sourceVersion, ")")
				if !ok {
					return APTCandidate{}, ErrAPTCandidate
				}
				entry.SourceVersion = value
			}
		}
		if !packageName.MatchString(entry.Source) || !intelligence.ValidVersion(entry.SourceVersion) ||
			!rolloutwire.ValidDigest(entry.SHA256) || (result.SHA256 != "" && result != entry) {
			return APTCandidate{}, ErrAPTCandidate
		}
		result = entry
	}
	return result, nil
}
