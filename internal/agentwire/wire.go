// Package agentwire defines requests authenticated by a per-host enrollment key.
package agentwire

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"time"
)

const (
	Path                   = "/usr/libexec/serverupdateops-agent"
	State                  = "/var/lib/serverupdateops-agent"
	MaxMessage             = 8 << 20
	MaxBinary              = 48 << 20
	MaxAPTSelectionBytes   = 2 << 20
	V10MaxAPTSelections    = 512
	LegacyMaxAPTSelections = 256
)

const (
	ProtocolV1  = "serverupdateops-agent-v1"
	ProtocolV2  = "serverupdateops-agent-v2"
	ProtocolV3  = "serverupdateops-agent-v3"
	ProtocolV4  = "serverupdateops-agent-v4"
	ProtocolV5  = "serverupdateops-agent-v5"
	ProtocolV6  = "serverupdateops-agent-v6"
	ProtocolV7  = "serverupdateops-agent-v7"
	ProtocolV8  = "serverupdateops-agent-v8"
	ProtocolV9  = "serverupdateops-agent-v9"
	ProtocolV10 = "serverupdateops-agent-v10"
	ProtocolV11 = "serverupdateops-agent-v11"
	ProtocolV12 = "serverupdateops-agent-v12"
	ProtocolV13 = "serverupdateops-agent-v13"

	APTUpgradeGroup           = "apt-upgrade-group"
	APTUpgradeSelected        = "apt-upgrade-selected"
	APTUpgradeOverridePhasing = "apt-upgrade-override-phasing"
)

type APTStage string

const (
	APTRefreshing APTStage = "refreshing"
	APTChecking   APTStage = "checking"
	APTInstalling APTStage = "installing"
	APTVerifying  APTStage = "verifying"
)

func (stage APTStage) Valid() bool {
	switch stage {
	case APTRefreshing, APTChecking, APTInstalling, APTVerifying:
		return true
	default:
		return false
	}
}

type ImageStage string

func (stage ImageStage) Valid() bool {
	switch stage {
	case "pulling_image", "replacing_container", "verifying_image", "restoring_image":
		return true
	default:
		return false
	}
}

type APTSelection struct {
	Package       string `json:"package"`
	Architecture  string `json:"architecture"`
	Candidate     string `json:"candidate"`
	ArchiveSHA256 string `json:"archive_sha256,omitempty"`
}

// APTGroup binds a repeated simulation to exactly the upgrades and new
// dependencies reviewed together. Initial selections have Reviewed unset.
type APTGroup struct {
	Selected        []APTSelection `json:"selected"`
	Additional      []APTSelection `json:"additional,omitempty"`
	NewDependencies []APTSelection `json:"new_dependencies,omitempty"`
	OverridePhasing bool           `json:"override_phasing,omitempty"`
	Reviewed        bool           `json:"reviewed,omitempty"`
}

var ErrRequest = errors.New("invalid or unauthorized agent request")

const JobInterrupted = "Agent stopped before recording a result. Check the last agent update to reconcile the outcome"

type Request struct {
	Version int             `json:"version"`
	ID      string          `json:"id"`
	At      time.Time       `json:"at"`
	Action  string          `json:"action"`
	Data    json.RawMessage `json:"data,omitempty"`
}

type Envelope struct {
	Message []byte `json:"message"`
	MAC     string `json:"mac"`
}

type Response struct {
	State  string          `json:"state"`
	Data   json.RawMessage `json:"data,omitempty"`
	Detail string          `json:"detail,omitempty"`
}

func Token(s string) bool {
	decoded, err := hex.DecodeString(s)
	return err == nil && len(decoded) == sha256.Size && hex.EncodeToString(decoded) == s
}

func Sign(key string, request Request) (Envelope, error) {
	if !Token(key) {
		return Envelope{}, ErrRequest
	}
	message, err := json.Marshal(request)
	if err != nil {
		return Envelope{}, err
	}
	return Envelope{Message: message, MAC: mac(key, message)}, nil
}

func Open(key string, envelope Envelope, now time.Time) (Request, error) {
	var request Request
	if !Token(key) || !hmac.Equal([]byte(mac(key, envelope.Message)), []byte(envelope.MAC)) ||
		Decode(envelope.Message, &request) != nil || request.Version != 1 || !Token(request.ID) ||
		request.At.Before(now.Add(-2*time.Minute)) || request.At.After(now.Add(30*time.Second)) {
		return Request{}, ErrRequest
	}
	return request, nil
}

func mac(key string, message []byte) string {
	k, _ := hex.DecodeString(key)
	h := hmac.New(sha256.New, k)
	h.Write([]byte("ServerUpdateOps host agent v1\n"))
	h.Write(message)
	return hex.EncodeToString(h.Sum(nil))
}

func Decode(data []byte, out any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(out) != nil || decoder.Decode(new(any)) != io.EOF {
		return ErrRequest
	}
	return nil
}
