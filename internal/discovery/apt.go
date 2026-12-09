package discovery

import (
	"context"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Package input travels over SSH stdin. The remote command is constant and
// passes that input to the package tools as a single, quoted argument.
const aptCommand = `PATH=/usr/bin:/bin
export PATH LC_ALL=C
unset APT_CONFIG
[ "$(id -u)" -gt 0 ] || exit 1
set -e
IFS= read -r requested
case "$requested" in ''|-*|*[!a-z0-9.+:-]*) exit 1;; esac
native=$(dpkg --print-architecture)
case "$requested" in
  *:*) selector=$requested ;;
  *) selector=$requested:$native ;;
esac
package_record() {
  dpkg-query --admindir=/var/lib/dpkg -W -f='${Package}\t${Architecture}\t${Version}\t${db:Status-Abbrev}\n' -- "$1" 2>/dev/null
}
record=$(package_record "$selector") || [ "$?" -eq 1 ]
if [ -z "$record" ]; then
  record=$(package_record "${selector%:*}:all") || [ "$?" -eq 1 ]
fi
policy=$(apt-cache -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache= policy -- "$selector")
installed=$(printf '%s\n' "$policy" | awk '$1 == "Installed:" {print $2}')
candidate=$(printf '%s\n' "$policy" | awk '$1 == "Candidate:" {print $2}')
relation=not_comparable
if [ -n "$installed" ] && [ "$installed" != '(none)' ] && [ -n "$candidate" ] && [ "$candidate" != '(none)' ]; then
  if dpkg --compare-versions "$candidate" eq "$installed"; then relation=equal
  elif dpkg --compare-versions "$candidate" gt "$installed"; then relation=newer
  elif dpkg --compare-versions "$candidate" lt "$installed"; then relation=older
  else exit 1
  fi
fi
printf 'serverupdateops-apt-v2\n%s\n%s\n%s\n%s\n' "$native" "$record" "$relation" "$policy"
printf 'serverupdateops-release\n'
if [ -r /etc/os-release ]; then os=/etc/os-release; else os=/usr/lib/os-release; fi
awk -F= '$1 == "ID" || $1 == "VERSION_ID" || $1 == "VERSION_CODENAME"' "$os"
printf 'serverupdateops-indexes\n'
format='$(FILENAME)|$(METAKEY)|$(DESCRIPTION)|$(ORIGIN)|$(LABEL)|$(SUITE)|$(CODENAME)|$(COMPONENT)|$(ARCHITECTURE)|$(TRUSTED)'
indexes=$(apt-get indextargets --format "$format" 'Identifier: Packages')
printf '%s\n' "$indexes" |
while IFS='|' read -r filename key description origin label suite codename component architecture trusted; do
  case "$filename" in
    /var/lib/apt/lists/*) ;;
    *) continue ;;
  esac
  case "${filename#/var/lib/apt/lists/}" in */*) continue ;; esac
  case "$filename" in *.lz4|*.xz|*.gz|*.bz2|*.zst|*.lzma) filename=${filename%.*} ;; esac
  suffix=$(printf '%s' "$key" | tr / _)
  case "$filename" in *_"$suffix") prefix=${filename%_"$suffix"} ;; *) continue ;; esac
  printf '%s|%s|%s|%s|%s|%s|%s|%s|' "$description" "$origin" "$label" "$suite" "$codename" "$component" "$architecture" "$trusted"
  release=${prefix}_InRelease
  if [ ! -f "$release" ]; then release=${prefix}_Release; fi
  if [ -f "$release" ] && [ ! -L "$release" ] && [ -r "$release" ]; then
    awk '/^Date: / {date=substr($0,7)} /^Valid-Until: / {until=substr($0,14)}
         /^(MD5Sum|SHA1|SHA256|SHA512):/ {exit}
         END {printf "%s|%s",date,until}' "$release"
  else
    printf '|'
  fi
  printf '\n'
done
printf 'serverupdateops-readiness\n'
space() { df -Pk "$1" 2>/dev/null | awk 'NR == 2 {print $4}'; }
lock() {
  device=$(stat -Lc '%Hd %Ld %i' "$1" 2>/dev/null) || return 0
  set -- $device
  [ "$#" -eq 3 ] && [ -r /proc/locks ] || return 0
  key=$(printf '%02x:%02x:%s' "$1" "$2" "$3")
  awk -v key="$key" '$2 != "->" && $6 == key {held=1} END {if (held) print "held"; else print "not_observed"}' /proc/locks 2>/dev/null
}
audit=unknown
if issues=$(dpkg --audit 2>/dev/null); then
  if [ -n "$issues" ]; then audit=issues_observed; else audit=no_issues_reported; fi
fi
printf '%s|%s|%s|%s|%s|%s\n' "$audit" "$(space /var/cache/apt/archives)" "$(space /var/lib/dpkg)" \
  "$(lock /var/lib/dpkg/lock-frontend)" "$(lock /var/lib/dpkg/lock)" "$(lock /var/lib/apt/lists/lock)"
printf 'serverupdateops-end\n' `

var (
	ErrPackage       = errors.New("package must be a Debian package name with an optional concrete architecture")
	ErrAPT           = errors.New("invalid or inconsistent APT evidence")
	packageName      = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]{1,127}$`)
	architectureName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	debianVersion    = regexp.MustCompile(`^[0-9][A-Za-z0-9.+:~_-]{0,255}$`)
	// apt-cache policy indents each version row by exactly five ASCII
	// characters. Its following, more deeply indented rows are sources.
	policyVersionRow = regexp.MustCompile(`^(?: \*\*\* |     )([^ ]+) +(-?[0-9]+)(?: \(phased [0-9]+%\))?$`)
)

type APTAssessment struct {
	Package                 string         `json:"package"`
	LookupArchitecture      string         `json:"lookup_architecture"`
	DPKG                    *DPKGRecord    `json:"dpkg,omitempty"`
	Installed               string         `json:"installed,omitempty"`
	Candidate               string         `json:"candidate,omitempty"`
	CandidatePriority       *int           `json:"candidate_priority,omitempty"`
	CandidateInCachedIndex  bool           `json:"candidate_in_cached_index"`
	Relation                string         `json:"candidate_relation"`
	Support                 ReleaseSupport `json:"release_support"`
	SecuritySources         []APTSource    `json:"security_sources"`
	CandidateSources        []APTSource    `json:"candidate_sources"`
	SecurityScope           string         `json:"candidate_security_scope"`
	SecurityUpdateCandidate bool           `json:"security_update_candidate"`
	Readiness               APTReadiness   `json:"readiness"`
}

type DPKGRecord struct {
	Architecture string `json:"architecture"`
	Version      string `json:"version,omitempty"`
	Status       string `json:"status_abbreviation"`
	Held         bool   `json:"held"`
}

func ValidatePackage(selector string) error {
	name, arch, qualified := strings.Cut(selector, ":")
	if !packageName.MatchString(name) || (qualified && (!architectureName.MatchString(arch) ||
		arch == "any" || arch == "native" || arch == "all" || arch == "source" ||
		strings.HasPrefix(arch, "any-") || strings.HasSuffix(arch, "-any"))) {
		return ErrPackage
	}
	return nil
}

func (s SSH) AssessAPT(ctx context.Context, destination, bastion, selector string) (APTAssessment, error) {
	if err := ValidatePackage(selector); err != nil {
		return APTAssessment{}, err
	}
	output, err := s.run(ctx, destination, bastion, aptCommand, selector+"\n")
	if err != nil {
		return APTAssessment{}, err
	}
	return parseAPT(selector, output, time.Now().UTC())
}

func parseAPT(selector, output string, now time.Time) (APTAssessment, error) {
	lines := strings.SplitN(output, "\n", 5)
	if len(lines) != 5 || lines[0] != "serverupdateops-apt-v2" || !architectureName.MatchString(lines[1]) {
		return APTAssessment{}, ErrAPT
	}
	name, arch, qualified := strings.Cut(selector, ":")
	if !qualified {
		arch = lines[1]
	}
	result := APTAssessment{Package: name, LookupArchitecture: arch, Relation: lines[3]}
	if lines[2] != "" {
		record := strings.Split(lines[2], "\t")
		if len(record) != 4 || record[0] != name || (record[1] != arch && record[1] != "all") ||
			(record[2] != "" && !debianVersion.MatchString(record[2])) || !validDPKGStatus(record[3]) {
			return APTAssessment{}, ErrAPT
		}
		result.DPKG = &DPKGRecord{Architecture: record[1], Version: record[2], Status: record[3], Held: record[3][0] == 'h'}
	}

	policy, evidence, err := parseAPTEvidence(lines[4], now)
	if err != nil {
		return APTAssessment{}, err
	}
	result.Support, result.Readiness = evidence.support, evidence.readiness
	result.CandidateSources = []APTSource{}
	result.SecuritySources = securityIndexes(evidence.indexes, arch)
	result.SecurityScope = "no_candidate"
	policy = strings.TrimRight(policy, "\n")
	if policy != "" {
		rows := strings.Split(policy, "\n")
		if len(rows) < 4 || (rows[0] != name+":" && rows[0] != name+":"+arch+":") ||
			strings.TrimSpace(rows[3]) != "Version table:" {
			return APTAssessment{}, ErrAPT
		}
		var ok bool
		if result.Installed, ok = policyField(rows[1], "  Installed: "); !ok {
			return APTAssessment{}, ErrAPT
		}
		if result.Candidate, ok = policyField(rows[2], "  Candidate: "); !ok {
			return APTAssessment{}, ErrAPT
		}
		if err := readCandidateSources(&result, rows[4:], evidence.indexes); err != nil {
			return APTAssessment{}, err
		}
	}
	if !consistentAPT(result) {
		return APTAssessment{}, ErrAPT
	}
	result.SecurityScope, result.SecurityUpdateCandidate = candidateSecurity(result)
	return result, nil
}

func validDPKGStatus(status string) bool {
	return len(status) == 3 && strings.ContainsRune("uihrp", rune(status[0])) &&
		strings.ContainsRune("ncHUFWti", rune(status[1])) && strings.ContainsRune(" R", rune(status[2]))
}

func policyField(row, prefix string) (string, bool) {
	value, ok := strings.CutPrefix(row, prefix)
	if value == "(none)" && ok {
		return "", true
	}
	return value, ok && debianVersion.MatchString(value)
}

func readCandidateSources(result *APTAssessment, rows []string, indexes map[string]APTSource) error {
	isCandidate := false
	for _, row := range rows {
		if version := policyVersionRow.FindStringSubmatch(row); version != nil {
			isCandidate = version[1] == result.Candidate
			if isCandidate {
				priority, err := strconv.Atoi(version[2])
				if err != nil || result.CandidatePriority != nil {
					return ErrAPT
				}
				result.CandidatePriority = &priority
			}
			continue
		}
		if !isCandidate {
			continue
		}
		source := strings.Fields(row)
		if len(source) >= 3 && strings.HasPrefix(row, "        ") && source[len(source)-1] == "Packages" {
			if _, err := strconv.Atoi(source[0]); err == nil {
				result.CandidateInCachedIndex = true
				descriptor := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(row), source[0]))
				entry, known := indexes[descriptor]
				if !known {
					entry = APTSource{SecurityPocket: "unknown", MetadataStatus: "unknown"}
				}
				result.CandidateSources = append(result.CandidateSources, entry)
			}
		}
	}
	return nil
}

func consistentAPT(result APTAssessment) bool {
	if result.Installed != "" && (result.DPKG == nil || result.DPKG.Version != result.Installed) {
		return false
	}
	if result.Installed == "" && result.DPKG != nil && result.DPKG.Status[1] == 'i' {
		return false
	}
	if result.Candidate == "" {
		return result.Relation == "not_comparable"
	}
	if result.CandidatePriority == nil {
		return false
	}
	if result.Installed == "" {
		return result.Relation == "not_comparable"
	}
	if result.Candidate == result.Installed {
		return result.Relation == "equal"
	}
	return result.Relation == "newer" || result.Relation == "older" || result.Relation == "equal"
}
