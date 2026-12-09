package discovery

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/mfuryto/serverupdateops/internal/intelligence"
)

const packageInventoryLimit = 5 << 20

const packageInventoryCommand = `PATH=/usr/bin:/bin
export PATH LC_ALL=C
set -e
[ "$(id -u)" -gt 0 ] || exit 1
printf 'serverupdateops-packages-v1\n'
if [ -r /etc/os-release ]; then os=/etc/os-release; else os=/usr/lib/os-release; fi
awk -F= '$1 == "ID" || $1 == "VERSION_ID" || $1 == "VERSION_CODENAME"' "$os"
printf 'serverupdateops-dpkg\n'
dpkg-query --admindir=/var/lib/dpkg -W -f='${db:Status-Abbrev}\t${Package}\t${Architecture}\t${Version}\t${source:Package}\t${source:Version}\n'
printf 'serverupdateops-end\n'`

var ErrPackageInventory = errors.New("invalid installed package inventory evidence")

type InstalledPackage struct {
	Binary        string `json:"binary"`
	Architecture  string `json:"architecture"`
	BinaryVersion string `json:"binary_version"`
	Source        string `json:"source"`
	SourceVersion string `json:"source_version"`
}

type PackageInventory struct {
	Release  ReleaseSupport
	Packages []InstalledPackage
}

func (s SSH) InstalledPackages(ctx context.Context, destination, bastion string) (PackageInventory, error) {
	output, err := s.runBounded(ctx, destination, bastion, packageInventoryCommand, "", packageInventoryLimit)
	if err != nil {
		return PackageInventory{}, err
	}
	return parsePackageInventory(output, time.Now().UTC())
}

func parsePackageInventory(output string, now time.Time) (PackageInventory, error) {
	header, ok := strings.CutPrefix(output, "serverupdateops-packages-v1\n")
	if !ok {
		return PackageInventory{}, ErrPackageInventory
	}
	release, body, ok := strings.Cut(header, "serverupdateops-dpkg\n")
	if !ok {
		return PackageInventory{}, ErrPackageInventory
	}
	body, ok = strings.CutSuffix(body, "serverupdateops-end\n")
	if !ok {
		return PackageInventory{}, ErrPackageInventory
	}
	identity := parseReleaseIdentity(release)
	if identity.id == "" || identity.version == "" || identity.codename == "" {
		return PackageInventory{}, ErrPackageInventory
	}
	result := PackageInventory{Release: classifySupport(identity, now), Packages: []InstalledPackage{}}
	seen := make(map[[2]string]bool)
	for line := range strings.SplitSeq(strings.TrimSuffix(body, "\n"), "\n") {
		if line == "" && body == "" {
			break
		}
		fields := strings.Split(line, "\t")
		if len(fields) != 6 || len(fields[0]) != 3 {
			return PackageInventory{}, ErrPackageInventory
		}
		// Include installed but partially configured or broken packages.
		if !strings.ContainsRune("iUFWtH", rune(fields[0][1])) {
			continue
		}
		pkg := InstalledPackage{fields[1], fields[2], fields[3], fields[4], fields[5]}
		key := [2]string{pkg.Binary, pkg.Architecture}
		if seen[key] || !packageName.MatchString(pkg.Binary) || !packageName.MatchString(pkg.Source) ||
			!architectureName.MatchString(pkg.Architecture) || !intelligence.ValidVersion(pkg.BinaryVersion) ||
			!intelligence.ValidVersion(pkg.SourceVersion) {
			return PackageInventory{}, ErrPackageInventory
		}
		seen[key] = true
		result.Packages = append(result.Packages, pkg)
	}
	return result, nil
}
