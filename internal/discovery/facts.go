package discovery

import (
	"errors"
	"regexp"
	"strconv"
	"strings"
)

const factsCommand = `PATH=/usr/bin:/bin
export PATH LC_ALL=C
[ "$(id -u)" -gt 0 ] || exit 1
set -e
printf 'serverupdateops-facts-v1\n'
uname -m
uname -r
read -r uptime rest < /proc/uptime
printf '%s\n' "$uptime"
for tool in apt-get dpkg docker; do
  if command -v "$tool" >/dev/null 2>&1; then printf 'yes\n'; else printf 'no\n'; fi
done
if [ -f /run/reboot-required ]; then printf 'yes\n'; else printf 'no\n'; fi
if [ -r /etc/os-release ]; then cat /etc/os-release; else cat /usr/lib/os-release; fi`

var (
	ErrFacts    = errors.New("invalid or incomplete SSH discovery evidence")
	factToken   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+~-]{0,127}$`)
	uptimeToken = regexp.MustCompile(`^[0-9]{1,12}(\.[0-9]{1,9})?$`)
)

type Facts struct {
	OSID                 string  `json:"os_id"`
	OSVersion            string  `json:"os_version,omitempty"`
	OSCodename           string  `json:"os_codename,omitempty"`
	Architecture         string  `json:"architecture"`
	Kernel               string  `json:"kernel"`
	UptimeSeconds        float64 `json:"uptime_seconds"`
	APTGetOnPath         bool    `json:"apt_get_on_path"`
	DPKGOnPath           bool    `json:"dpkg_on_path"`
	DockerCLIOnPath      bool    `json:"docker_cli_on_path"`
	RebootRequiredMarker bool    `json:"reboot_required_marker"`
}

func parseFacts(output string) (Facts, error) {
	lines := strings.SplitN(output, "\n", 9)
	if len(lines) != 9 || lines[0] != "serverupdateops-facts-v1" ||
		!factToken.MatchString(lines[1]) || !factToken.MatchString(lines[2]) ||
		!uptimeToken.MatchString(lines[3]) {
		return Facts{}, ErrFacts
	}
	uptime, err := strconv.ParseFloat(lines[3], 64)
	if err != nil {
		return Facts{}, ErrFacts
	}
	for _, flag := range lines[4:8] {
		if flag != "yes" && flag != "no" {
			return Facts{}, ErrFacts
		}
	}
	var id, version, codename string
	seen := make(map[string]bool)
	for line := range strings.SplitSeq(lines[8], "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok || (key != "ID" && key != "VERSION_ID" && key != "VERSION_CODENAME") {
			continue
		}
		if seen[key] {
			return Facts{}, ErrFacts
		}
		seen[key] = true
		for _, quote := range []string{`"`, "'"} {
			if unquoted, ok := strings.CutPrefix(value, quote); ok {
				var closed bool
				value, closed = strings.CutSuffix(unquoted, quote)
				if !closed {
					return Facts{}, ErrFacts
				}
				break
			}
		}
		if !(key == "VERSION_CODENAME" && value == "") && !factToken.MatchString(value) {
			return Facts{}, ErrFacts
		}
		switch key {
		case "ID":
			id = value
		case "VERSION_ID":
			version = value
		case "VERSION_CODENAME":
			codename = value
		}
	}
	if id == "" {
		return Facts{}, ErrFacts
	}
	return Facts{
		OSID: id, OSVersion: version, OSCodename: codename, Architecture: lines[1], Kernel: lines[2],
		UptimeSeconds: uptime, APTGetOnPath: lines[4] == "yes", DPKGOnPath: lines[5] == "yes",
		DockerCLIOnPath: lines[6] == "yes", RebootRequiredMarker: lines[7] == "yes",
	}, nil
}
