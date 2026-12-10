package hostagent

import (
	"strings"
	"testing"
)

func TestAPTPlanRejectsUnsupportedChanges(t *testing.T) {
	good := "1 upgraded, 0 newly installed, 0 to remove and 4 not upgraded.\n" +
		"Inst example:amd64 [1.0] (2.0 Debian [amd64])\nConf example:amd64 (2.0 Debian [amd64])\n"
	result, err := readAPTPlan(good)
	if err != nil || len(result) != 1 || result[0] != (aptChange{"example:amd64", "1.0", "2.0"}) {
		t.Fatalf("expected exact candidate: %+v (%v)", result, err)
	}
	for _, change := range []string{
		good + "Remv extra [1.0]\n",
		strings.ReplaceAll(good, "example:amd64 [1.0]", "example:amd64"),
		strings.ReplaceAll(good, "Conf example:amd64 (2.0", "Conf another (2.0"),
		strings.ReplaceAll(good, "1 upgraded", "2 upgraded"),
		"",
	} {
		if _, err := readAPTPlan(change); err == nil {
			t.Errorf("accepted %q", change)
		}
	}
}
