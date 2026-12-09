package discovery

import (
	"errors"
	"testing"
	"time"
)

func TestParsePackageInventory(t *testing.T) {
	const inventory = "serverupdateops-packages-v1\nID=debian\nVERSION_ID=\"13\"\nVERSION_CODENAME=trixie\nserverupdateops-dpkg\n" +
		"ii \tfixture-bin\tamd64\t1.0+b1\tfixture\t1.0\n" +
		"hi \tfixture-bin\ti386\t1.0+b1\tfixture\t1.0\n" +
		"rc \tremoved-fixture\tall\t1.0\tfixture\t1.0\n"
	const end = "serverupdateops-end\n"
	result, err := parsePackageInventory(inventory+end, time.Now())
	if err != nil || len(result.Packages) != 2 || result.Release.Codename != "trixie" ||
		result.Packages[0].Source != "fixture" || result.Packages[0].SourceVersion != "1.0" {
		t.Fatalf("unexpected inventory: %+v, %v", result, err)
	}
	for _, input := range []string{inventory, inventory + "ii \tfixture-bin\tamd64\t1.0\tfixture\t1.0\n" + end} {
		if _, err := parsePackageInventory(input, time.Now()); !errors.Is(err, ErrPackageInventory) {
			t.Errorf("accepted invalid package evidence: %v", err)
		}
	}
}
