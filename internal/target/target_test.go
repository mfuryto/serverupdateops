package target

import "testing"

func TestValidateSSHDestination(t *testing.T) {
	for _, dest := range []string{"fixture", "192.0.2.10", "2001:db8::10", "operator@fixture", "_svc@192.0.2.10", "relay@2001:db8::10"} {
		if err := ValidateDestination(dest); err != nil {
			t.Errorf("valid destination %q was rejected: %v", dest, err)
		}
	}
	for _, dest := range []string{"@fixture", "operator@", "-l@fixture", "operator@-host", "operator@user@fixture",
		"operator:password@fixture", "operator@fixture:2222", "operator@fe80::1%eth0", "user$(id)@fixture",
		"user name@fixture", "user\nname@fixture", "https://fixture", "user@[2001:db8::10]"} {
		if err := ValidateDestination(dest); err == nil {
			t.Errorf("invalid destination %q was accepted", dest)
		}
	}
}
