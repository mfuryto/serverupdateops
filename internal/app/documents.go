// Package app provides shared local use cases for CLI and terminal views.
package app

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"time"

	"github.com/mfuryto/serverupdateops/internal/local"
)

const SchemaVersion = 1

var (
	ErrCorrupt = errors.New("invalid or corrupt local document")
	ErrVersion = errors.New("unsupported local schema version")
	ErrLegacy  = errors.New("configuration requires config migrate")
)

type Config struct {
	SchemaVersion int  `json:"schema_version"`
	CompactView   bool `json:"compact_view"`
}

type State struct {
	SchemaVersion int       `json:"schema_version"`
	CreatedAt     time.Time `json:"created_at"`
}

// objectFields rejects duplicate keys, trailing values and non-object inputs.
// Errors deliberately omit input, including unexpected keys and their values.
func objectFields(data []byte) (map[string]json.RawMessage, error) {
	if len(data) > local.MaxSize {
		return nil, ErrCorrupt
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return nil, ErrCorrupt
	}
	fields := make(map[string]json.RawMessage)
	for decoder.More() {
		token, err := decoder.Token()
		key, ok := token.(string)
		if err != nil || !ok || fields[key] != nil {
			return nil, ErrCorrupt
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return nil, ErrCorrupt
		}
		fields[key] = value
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') {
		return nil, ErrCorrupt
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, ErrCorrupt
	}
	return fields, nil
}

func decodeObject(data []byte) (map[string]json.RawMessage, int, error) {
	fields, err := objectFields(data)
	if err != nil {
		return nil, 0, err
	}
	var version *int
	if !field(fields, "schema_version", &version) || version == nil {
		return nil, 0, ErrCorrupt
	}
	return fields, *version, nil
}

func field(fields map[string]json.RawMessage, key string, dst any) bool {
	return json.Unmarshal(fields[key], dst) == nil
}

func decodeConfig(data []byte) (Config, bool, error) {
	fields, version, err := decodeObject(data)
	if err != nil {
		return Config{}, false, err
	}
	key := "compact_view"
	switch version {
	case 0:
		key = "compact"
	case SchemaVersion:
	default:
		return Config{}, false, ErrVersion
	}
	var compact *bool
	if len(fields) != 2 || !field(fields, key, &compact) || compact == nil {
		return Config{}, false, ErrCorrupt
	}
	return Config{SchemaVersion: SchemaVersion, CompactView: *compact}, version == 0, nil
}

func decodeState(data []byte) (State, error) {
	fields, version, err := decodeObject(data)
	if err != nil {
		return State{}, err
	}
	if version != SchemaVersion {
		return State{}, ErrVersion
	}
	state := State{SchemaVersion: version}
	if len(fields) != 2 || !field(fields, "created_at", &state.CreatedAt) || state.CreatedAt.IsZero() {
		return State{}, ErrCorrupt
	}
	return state, nil
}
