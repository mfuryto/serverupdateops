package registry

import (
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

func TestCompatibleTagsUseNumericOrder(t *testing.T) {
	got, err := LatestCompatibleTags("v1.9.0", []string{
		"v1.9.1", "v1.10.0", "v2.0.0", "v1.11.0-rc1", "v1.12", "1.12.0", "latest", "v1.10.0",
	})
	if err != nil || !slices.Equal(got, []string{"v1.10.0", "v1.9.1"}) {
		t.Fatalf("wrong stable tag candidates: %v (%v)", got, err)
	}
}

func TestTagPaginationKeepsOriginalRepository(t *testing.T) {
	var calls int
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.URL.Path != "/v2/team/image/tags/list" {
			t.Errorf("unexpected registry path: %s", r.URL.Path)
			w.WriteHeader(404)
			return
		}
		switch r.URL.Query().Get("last") {
		case "":
			w.Header().Set("Link", `<https://untrusted.invalid/v2/elsewhere/tags/list?n=100&last=1.2.3>; rel="next"`)
			io.WriteString(w, `{"name":"team/image","tags":["1.2.3"]}`)
		case "1.2.3":
			io.WriteString(w, `{"name":"team/image","tags":["1.2.4"]}`)
		default:
			t.Error("unexpected pagination cursor")
			w.WriteHeader(400)
		}
	}))
	defer server.Close()
	client := Client{transport: server.Client().Transport}
	tags, err := client.ListTags(t.Context(), Reference{strings.TrimPrefix(server.URL, "https://"), "team/image", "1.2.3"})
	if err != nil || !slices.Equal(tags.Names, []string{"1.2.3", "1.2.4"}) || tags.Limited || calls != 2 {
		t.Fatalf("unexpected pages: %+v (%v), %d calls", tags, err, calls)
	}
}
