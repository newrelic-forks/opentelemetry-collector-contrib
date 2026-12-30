// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package nrserviceidprocessor

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/pdata/pprofile"
)

func TestDropUnidentifiedProfiles(t *testing.T) {
	attrs := map[string]any{"process.pid": int64(5000), "process.executable.name": "nginx"}
	call := fmt.Sprintf("ByProfilerPID(,5000,nginx,%d,%d)", profileTime, profileTime+profileDuration)
	tests := []struct {
		name     string
		drop     bool
		scope    string
		hits     map[string]string
		wantKept int
	}{
		{name: "identified profile is kept and named", drop: true, scope: profilerScope, hits: map[string]string{call: agentName}, wantKept: 1},
		{name: "unidentified profile is dropped", drop: true, scope: profilerScope, wantKept: 0},
		{name: "unidentified profile is kept when the option is off", drop: false, scope: profilerScope, wantKept: 1},
		{name: "profiles from another sender are not dropped", drop: true, scope: "some/other-sender", wantKept: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pd := pprofile.NewProfiles()
			rp := pd.ResourceProfiles().AppendEmpty()
			require.NoError(t, rp.Resource().Attributes().FromRaw(attrs))
			sp := rp.ScopeProfiles().AppendEmpty()
			sp.Scope().SetName(tt.scope)
			profile := sp.Profiles().AppendEmpty()
			profile.SetTime(profileTime)
			profile.SetDurationNano(profileDuration)
			p := &nrServiceID{resolver: &fakeResolver{hits: tt.hits}, dropUnidentifiedProfiles: tt.drop}
			out, err := p.processProfiles(t.Context(), pd)
			require.NoError(t, err)
			assert.Equal(t, tt.wantKept, out.ResourceProfiles().Len())
			if tt.hits != nil && tt.wantKept == 1 {
				name, _ := out.ResourceProfiles().At(0).Resource().Attributes().Get("service.name")
				assert.Equal(t, agentName, name.Str())
			}
		})
	}
}
