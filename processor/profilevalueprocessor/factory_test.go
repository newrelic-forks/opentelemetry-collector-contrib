// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package profilevalueprocessor

import (
	"testing"

	"github.com/newrelic-forks/opentelemetry-collector-contrib/processor/profilevalueprocessor/internal/metadata"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/component/componenttest"
	"go.opentelemetry.io/collector/consumer/consumertest"
	"go.opentelemetry.io/collector/pdata/pprofile"
	"go.opentelemetry.io/collector/processor/processortest"
	"go.opentelemetry.io/collector/processor/xprocessor"
)

// TestPipeline runs profiles through a processor built by the factory, to check the wiring: the
// processor declares that it mutates data and fills the value of a sample that has none.
func TestPipeline(t *testing.T) {
	ctx := t.Context()
	sink := new(consumertest.ProfilesSink)
	f := NewFactory()
	p, err := f.(xprocessor.Factory).CreateProfiles(ctx, processortest.NewNopSettings(metadata.Type), f.CreateDefaultConfig(), sink)
	require.NoError(t, err)
	require.NoError(t, p.Start(ctx, componenttest.NewNopHost()))
	assert.True(t, p.Capabilities().MutatesData)

	pd := pprofile.NewProfiles()
	sample := pd.ResourceProfiles().AppendEmpty().ScopeProfiles().AppendEmpty().Profiles().AppendEmpty().Samples().AppendEmpty()
	sample.TimestampsUnixNano().FromRaw([]uint64{1, 2, 3})
	require.NoError(t, p.ConsumeProfiles(ctx, pd))

	require.Len(t, sink.AllProfiles(), 1)
	got := sink.AllProfiles()[0].ResourceProfiles().At(0).ScopeProfiles().At(0).Profiles().At(0).Samples().At(0)
	assert.Equal(t, []int64{3}, got.Values().AsRaw())
	require.NoError(t, p.Shutdown(ctx))
}
