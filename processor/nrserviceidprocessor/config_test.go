// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package nrserviceidprocessor

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/confmap"
)

func TestConfig(t *testing.T) {
	tests := []struct {
		name     string
		conf     map[string]any
		wantID   component.ID
		wantDrop bool
		wantErr  string
	}{
		{
			name:   "extension without a name",
			conf:   map[string]any{"extension": "nrserviceid"},
			wantID: component.MustNewID("nrserviceid"),
		},
		{
			name:   "extension with a name",
			conf:   map[string]any{"extension": "nrserviceid/primary"},
			wantID: component.MustNewIDWithName("nrserviceid", "primary"),
		},
		{
			name:     "drop_unidentified_profiles set",
			conf:     map[string]any{"extension": "nrserviceid", "drop_unidentified_profiles": true},
			wantID:   component.MustNewID("nrserviceid"),
			wantDrop: true,
		},
		{
			name:    "extension unset",
			conf:    map[string]any{},
			wantErr: `"extension" is required`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := createDefaultConfig().(*Config)
			require.NoError(t, confmap.NewFromStringMap(tt.conf).Unmarshal(cfg))

			err := cfg.Validate()
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.wantID, cfg.Extension)
			assert.Equal(t, tt.wantDrop, cfg.DropUnidentifiedProfiles)
		})
	}
}
