package intelligence

import (
	"strings"
)

// splitVersion separates the Debian epoch, upstream version and last revision.
func splitVersion(value string) (epoch, upstream, revision string, valid bool) {
	if !debVersion.MatchString(value) {
		return "", "", "", false
	}
	epoch, upstream, hasEpoch := strings.Cut(value, ":")
	if !hasEpoch {
		epoch, upstream = "0", value
	}
	if strings.Trim(epoch, "0123456789") != "" || upstream == "" || !digit(upstream[0]) {
		return "", "", "", false
	}
	revision = "0"
	if i := strings.LastIndexByte(upstream, '-'); i >= 0 {
		upstream, revision = upstream[:i], upstream[i+1:]
		if revision == "" || strings.Contains(revision, ":") {
			return "", "", "", false
		}
	}
	return epoch, upstream, revision, true
}

func ValidVersion(value string) bool {
	_, _, _, valid := splitVersion(value)
	return valid
}

// CompareVersions compares previously validated Debian versions.
func CompareVersions(left, right string) int {
	le, lu, lr, _ := splitVersion(left)
	re, ru, rr, _ := splitVersion(right)
	if order := compareDigits(le, re); order != 0 {
		return order
	}
	if order := compareVersionPart(lu, ru); order != 0 {
		return order
	}
	return compareVersionPart(lr, rr)
}

func digit(c byte) bool { return c >= '0' && c <= '9' }

func compareDigits(left, right string) int {
	left, right = strings.TrimLeft(left, "0"), strings.TrimLeft(right, "0")
	if len(left) != len(right) {
		return len(left) - len(right)
	}
	return strings.Compare(left, right)
}

func versionOrder(value string, index int) int {
	if index == len(value) || digit(value[index]) {
		return 0
	}
	c := value[index]
	switch {
	case c == '~':
		return -1
	case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z':
		return int(c)
	default:
		return int(c) + 256
	}
}

func compareVersionPart(left, right string) int {
	for i, j := 0, 0; i < len(left) || j < len(right); {
		for (i < len(left) && !digit(left[i])) || (j < len(right) && !digit(right[j])) {
			order := versionOrder(left, i) - versionOrder(right, j)
			if order != 0 {
				return order
			}
			i++
			j++
		}
		startI, startJ := i, j
		for i < len(left) && digit(left[i]) {
			i++
		}
		for j < len(right) && digit(right[j]) {
			j++
		}
		if order := compareDigits(left[startI:i], right[startJ:j]); order != 0 {
			return order
		}
	}
	return 0
}
