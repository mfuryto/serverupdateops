// Package target validates explicit inventory identifiers and SSH destinations.
package target

import (
	"errors"
	"net/netip"
	"regexp"
)

var (
	labelPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
	aliasPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,252}$`)
)

func ValidLabel(label string) bool {
	return labelPattern.MatchString(label)
}

func ValidateDestination(destination string) error {
	if address, err := netip.ParseAddr(destination); err == nil && address.Zone() == "" {
		return nil
	}
	if aliasPattern.MatchString(destination) {
		return nil
	}
	return errors.New("destination must be an OpenSSH alias or an unbracketed IP address")
}
