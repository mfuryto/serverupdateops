package app

import (
	"errors"
	"testing"
)

func TestConfigurationSchemas(t *testing.T) {
	for _, tc := range []struct {
		data   string
		legacy bool
		err    error
	}{
		{`{"schema_version":0,"compact":true}`, true, nil},
		{`{"schema_version":1,"compact_view":true}`, false, nil},
		{`{"schema_version":2,"future":true,"extra":{}}`, false, ErrVersion},
		{`{"schema_version":1,"compact_view":null}`, false, ErrCorrupt},
		{`{"schema_version":1,"compact_view":true,"compact_view":false}`, false, ErrCorrupt},
		{`{"schema_version":1,"compact":true}`, false, ErrCorrupt},
		{`{"schema_version":null,"compact_view":true}`, false, ErrCorrupt},
		{`{"schema_version":1,"compact_view":true} {}`, false, ErrCorrupt},
		{`{"schema_version":1`, false, ErrCorrupt},
	} {
		cfg, legacy, err := decodeConfig([]byte(tc.data))
		if !errors.Is(err, tc.err) || legacy != tc.legacy {
			t.Errorf("%s: legacy=%v error=%v", tc.data, legacy, err)
		}
		if err == nil && (!cfg.CompactView || cfg.SchemaVersion != SchemaVersion) {
			t.Errorf("%s: unexpected config %+v", tc.data, cfg)
		}
	}
}

func FuzzDocuments(f *testing.F) {
	f.Add([]byte(`{"schema_version":1,"compact_view":false}`))
	f.Add([]byte(`{"schema_version":0,"compact":true}`))
	f.Add([]byte(`{"schema_version":1,"created_at":"2026-01-01T00:00:00Z"}`))
	f.Add([]byte(`{"schema_version":1,"created_at":null}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		cfg, _, err := decodeConfig(data)
		if err == nil && cfg.SchemaVersion != SchemaVersion {
			t.Fatal("configuration escaped schema validation")
		}
		state, err := decodeState(data)
		if err == nil && (state.SchemaVersion != SchemaVersion || state.CreatedAt.IsZero()) {
			t.Fatal("state escaped schema validation")
		}
	})
}
