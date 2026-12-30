// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package profilevalueprocessor // import "github.com/newrelic-forks/opentelemetry-collector-contrib/processor/profilevalueprocessor"

import (
	"context"

	"go.opentelemetry.io/collector/pdata/pprofile"
)

// The eBPF profiler sends its on-CPU samples without values: a sample is one occurrence of a stack,
// and its timestamps say how often the stack occurred. A consumer that sums the values, as the New
// Relic flamegraph does, then sees zero. processProfiles gives each sample without a value one, the
// number of its timestamps (at least 1); samples that carry a value are left as they are.
func processProfiles(_ context.Context, pd pprofile.Profiles) (pprofile.Profiles, error) {
	for _, rp := range pd.ResourceProfiles().All() {
		for _, sp := range rp.ScopeProfiles().All() {
			for _, prof := range sp.Profiles().All() {
				for _, sample := range prof.Samples().All() {
					if sample.Values().Len() > 0 {
						continue
					}
					sample.Values().Append(max(1, int64(sample.TimestampsUnixNano().Len())))
				}
			}
		}
	}
	return pd, nil
}
