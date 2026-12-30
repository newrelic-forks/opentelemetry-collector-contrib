// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package profilevalueprocessor

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/pdata/pprofile"
)

// profiles builds one profile whose samples carry the given values and timestamp counts.
func profiles(samples ...struct {
	values     []int64
	timestamps []uint64
},
) pprofile.Profiles {
	pd := pprofile.NewProfiles()
	prof := pd.ResourceProfiles().AppendEmpty().ScopeProfiles().AppendEmpty().Profiles().AppendEmpty()
	for _, s := range samples {
		sample := prof.Samples().AppendEmpty()
		sample.Values().FromRaw(s.values)
		sample.TimestampsUnixNano().FromRaw(s.timestamps)
	}
	return pd
}

type spec = struct {
	values     []int64
	timestamps []uint64
}

func valuesOf(pd pprofile.Profiles) [][]int64 {
	var out [][]int64
	for _, rp := range pd.ResourceProfiles().All() {
		for _, sp := range rp.ScopeProfiles().All() {
			for _, prof := range sp.Profiles().All() {
				for _, sample := range prof.Samples().All() {
					out = append(out, sample.Values().AsRaw())
				}
			}
		}
	}
	return out
}

func TestProcessProfiles(t *testing.T) {
	tests := []struct {
		name string
		in   []spec
		want [][]int64
	}{
		{"empty values get the timestamp count", []spec{{nil, []uint64{1, 2, 3}}}, [][]int64{{3}}},
		{"empty values and no timestamps get one", []spec{{nil, nil}}, [][]int64{{1}}},
		{"existing values are left as they are", []spec{{[]int64{42}, []uint64{1, 2}}}, [][]int64{{42}}},
		{"each sample is handled on its own", []spec{{nil, []uint64{1, 2}}, {[]int64{7}, []uint64{1}}, {nil, []uint64{9}}}, [][]int64{{2}, {7}, {1}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := processProfiles(t.Context(), profiles(tt.in...))
			require.NoError(t, err)
			assert.Equal(t, tt.want, valuesOf(got))
		})
	}
}

func TestProcessProfilesWithoutProfiles(t *testing.T) {
	got, err := processProfiles(t.Context(), pprofile.NewProfiles())
	require.NoError(t, err)
	assert.Equal(t, 0, got.ResourceProfiles().Len())
}
