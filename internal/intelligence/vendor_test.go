package intelligence

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"
)

type fixtureTransport func(*http.Request) (*http.Response, error)

func (transport fixtureTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return transport(req)
}

func TestVendorFetchDebian(t *testing.T) {
	body := `{"fixture":{"CVE-2026-0101":{"releases":{"trixie":{"status":"resolved","fixed_version":"1:2.0-1","urgency":"high"}}},"CVE-2026-0102":{"releases":{"trixie":{"status":"resolved","fixed_version":"0"}}},"CVE-2026-0103":{"releases":{"trixie":{"status":"open"}}},"CVE-2026-0104":{"releases":{"trixie":{"status":"undetermined"}}},"CVE-2026-0105":{"releases":{"bookworm":{"status":"open"}}}}}`
	client := &http.Client{Transport: fixtureTransport(func(req *http.Request) (*http.Response, error) {
		if req.Method != http.MethodGet || req.URL.String() != DebianURL || req.Body != nil ||
			req.Header.Get("Authorization") != "" || req.Header.Get("Accept-Encoding") != "identity" {
			t.Fatalf("unexpected request: %+v", req)
		}
		return &http.Response{StatusCode: 200, Header: http.Header{"Last-Modified": {time.Now().UTC().Format(http.TimeFormat)}}, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	snapshot, err := fetchVendor(context.Background(), "debian", "trixie", client)
	if err != nil {
		t.Fatal(err)
	}
	want := []Advisory{
		{ID: "CVE-2026-0101", SourcePackage: "fixture", Status: "fixed", FixedVersion: "1:2.0-1", Severity: "high"},
		{ID: "CVE-2026-0102", SourcePackage: "fixture", Status: "not_affected", Severity: "unknown"},
		{ID: "CVE-2026-0103", SourcePackage: "fixture", Status: "affected", Severity: "unknown"},
		{ID: "CVE-2026-0104", SourcePackage: "fixture", Status: "unknown", Severity: "unknown"},
	}
	if !slices.Equal(snapshot.Advisories, want) || snapshot.SourceSHA256 != Fingerprint([]byte(body)) || snapshot.SourceModified.IsZero() {
		t.Fatalf("unexpected Debian snapshot: %+v", snapshot)
	}
	for _, input := range []string{body + "{}", body[:len(body)-1], `{"fixture":{}, "fixture":{}}`, `{}`} {
		if _, err := normalizeDebian(strings.NewReader(input), "trixie"); !errors.Is(err, ErrVendor) {
			t.Errorf("accepted invalid Debian input %q: %v", input, err)
		}
	}
}

func TestVendorFetchUbuntu(t *testing.T) {
	const oval = `<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" xmlns:l="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux">
<definitions>
<definition class="vulnerability"><metadata><reference source="CVE" ref_id="CVE-2026-0101"/><advisory><severity>High</severity></advisory></metadata>
<criteria><extend_definition applicability_check="true" definition_ref="oval:com.ubuntu.noble:def:100"/>
<criteria operator="OR"><criterion test_ref="oval:com.ubuntu.noble:tst:1"/><criterion test_ref="oval:com.ubuntu.noble:tst:2"/></criteria></criteria></definition>
<definition class="vulnerability"><metadata><reference source="CVE" ref_id="CVE-2026-0102"/></metadata>
<criteria><extend_definition applicability_check="true" definition_ref="oval:com.ubuntu.noble:def:100"/>
<criteria operator="AND"><criterion test_ref="oval:com.ubuntu.noble:tst:1"/><criterion test_ref="oval:com.ubuntu.noble:tst:2"/></criteria></criteria></definition>
</definitions>
<tests>
<l:dpkginfo_test id="oval:com.ubuntu.noble:tst:1" check="at least one"><l:object object_ref="oval:com.ubuntu.noble:obj:1"/><l:state state_ref="oval:com.ubuntu.noble:ste:1"/></l:dpkginfo_test>
<l:dpkginfo_test id="oval:com.ubuntu.noble:tst:2" check="at least one"><l:object object_ref="oval:com.ubuntu.noble:obj:2"/></l:dpkginfo_test>
</tests>
<objects>
<l:dpkginfo_object id="oval:com.ubuntu.noble:obj:1"><l:name var_ref="oval:com.ubuntu.noble:var:1" var_check="at least one"/></l:dpkginfo_object>
<l:dpkginfo_object id="oval:com.ubuntu.noble:obj:2"><l:name>uncertain</l:name></l:dpkginfo_object>
</objects>
<states><l:dpkginfo_state id="oval:com.ubuntu.noble:ste:1"><l:evr datatype="debian_evr_string" operation="less than">2.0-1ubuntu1</l:evr></l:dpkginfo_state></states>
<variables><constant_variable id="oval:com.ubuntu.noble:var:1" datatype="string"><value>fixture-bin</value><value>fixture-doc</value></constant_variable></variables>
</oval_definitions>`
	bzip2 := exec.Command("/usr/bin/bzip2", "--compress", "--stdout")
	bzip2.Stdin = strings.NewReader(oval)
	compressed, err := bzip2.Output()
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: fixtureTransport(func(req *http.Request) (*http.Response, error) {
		if req.URL.String() != UbuntuURL+"com.ubuntu.noble.cve.oval.xml.bz2" || req.Body != nil {
			t.Fatalf("unexpected request: %+v", req)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(compressed))}, nil
	})}
	snapshot, err := fetchVendor(context.Background(), "ubuntu", "noble", client)
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshot.Advisories) != 3 || snapshot.Advisories[0].FixedVersion != "2.0-1ubuntu1" ||
		snapshot.Advisories[1].BinaryPackage != "fixture-doc" || snapshot.Advisories[2].Status != "unknown" ||
		snapshot.SourceSHA256 != Fingerprint(compressed) || snapshot.SkippedDefinitions != 1 {
		t.Fatalf("unexpected Ubuntu snapshot: %+v", snapshot)
	}
	for _, invalid := range [][]byte{compressed[:len(compressed)-5], append(bytes.Clone(compressed), 'X')} {
		if _, _, err := normalizeUbuntu(context.Background(), invalid, "noble"); !errors.Is(err, ErrVendor) {
			t.Fatalf("invalid bzip2 was not rejected: %v", err)
		}
	}
}

func TestCompareVersionsAgainstDPKG(t *testing.T) {
	cases := [][2]string{
		{"1:2.0~rc1-1", "1:2.0-1"}, {"1:1.0-1", "2.0-9"}, {"1.0", "1.0-0"},
		{"1.0-1+deb12u2", "1.0-1+deb12u10"}, {"1.0-1ubuntu1.01", "1.0-1ubuntu1.1"},
		{"2.0", "2.0a"}, {"2.0a", "2.0+"}, {"3.0~~", "3.0~"}, {"0008:1", "9:1"},
	}
	for _, pair := range cases {
		left, right := pair[0], pair[1]
		if !ValidVersion(left) || !ValidVersion(right) {
			t.Fatalf("unexpected invalid fixture: %s %s", left, right)
		}
		order := CompareVersions(left, right)
		relation := "eq"
		switch {
		case order < 0:
			relation = "lt"
		case order > 0:
			relation = "gt"
		}
		if out, err := exec.Command("/usr/bin/dpkg", "--compare-versions", left, relation, right).CombinedOutput(); err != nil {
			t.Errorf("comparison disagrees with dpkg: %s %s %s: %v (%s)", left, relation, right, err, out)
		}
	}
}
