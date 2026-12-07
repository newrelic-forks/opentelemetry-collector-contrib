// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package nrpostgresqlreceiver

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"go.opentelemetry.io/collector/featuregate"
)

// The upstream postgresqlreceiver registers "postgresqlreceiver.preciselagmetrics".
// Both receivers are linked into the NR collector build, so this receiver must
// use its own gate ID or the collector panics at startup.
func TestPreciseLagGateIDDoesNotCollideWithUpstream(t *testing.T) {
	ids := map[string]bool{}
	featuregate.GlobalRegistry().VisitAll(func(g *featuregate.Gate) { ids[g.ID()] = true })

	assert.True(t, ids["receiver.nrpostgresql.preciselagmetrics"])
	assert.False(t, ids["postgresqlreceiver.preciselagmetrics"])
}
