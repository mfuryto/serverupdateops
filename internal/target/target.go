// Package target validates explicit inventory identifiers and SSH destinations.
package target

import (
	"errors"
	"net/netip"
	"regexp"
	"strings"
)

var (
	labelPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
	aliasPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,252}$`)
	userPattern  = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$`)
)

func ValidLabel(label string) bool {
	return labelPattern.MatchString(label)
}

func ValidateDestination(destination string) error {
	user, host := SplitDestination(destination)
	if host != destination && !userPattern.MatchString(user) {
		return errors.New("SSH username must contain 1 to 64 letters, numbers, underscores, dots or hyphens and begin with a letter, number or underscore")
	}
	if address, err := netip.ParseAddr(host); err == nil && address.Zone() == "" {
		return nil
	}
	if aliasPattern.MatchString(host) {
		return nil
	}
	return errors.New("destination must be an OpenSSH alias or an unbracketed IP address, with an optional SSH username")
}

// SplitDestination separates the explicit login from the alias or address.
// ValidateDestination must be called before these values are used.
func SplitDestination(destination string) (user, host string) {
	if user, host, ok := strings.Cut(destination, "@"); ok {
		return user, host
	}
	return "", destination
}

// ExplicitRoot reports whether inventory explicitly selects the root login.
func ExplicitRoot(destination string) bool {
	user, _ := SplitDestination(destination)
	return user == "root"
}
