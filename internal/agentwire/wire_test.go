package agentwire

import (
	"strings"
	"testing"
	"time"
)

func TestEnrollmentKeyAndExpiry(t *testing.T) {
	now := time.Now()
	key, id := strings.Repeat("a", 64), strings.Repeat("b", 64)
	packet, err := Sign(key, Request{Version: 1, ID: id, At: now, Action: "apt-upgrade"})
	if err != nil {
		t.Fatal(err)
	}
	if request, err := Open(key, packet, now); err != nil || request.Action != "apt-upgrade" {
		t.Fatalf("authorized request: %+v (%v)", request, err)
	}
	if _, err := Open(key, packet, now.Add(3*time.Minute)); err == nil {
		t.Fatal("accepted expired request")
	}
	if _, err := Open(strings.Repeat("c", 64), packet, now); err == nil {
		t.Fatal("accepted another host's key")
	}
	packet.Message[len(packet.Message)-2] ^= 1
	if _, err := Open(key, packet, now); err == nil {
		t.Fatal("accepted a modified payload")
	}
}
