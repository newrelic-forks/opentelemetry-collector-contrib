// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package postgresqlreceiver // import "github.com/open-telemetry/opentelemetry-collector-contrib/receiver/postgresqlreceiver"

import (
	"slices"
	"time"
)

// retrySpacing is the longest wait between retries of a failed database; a shorter
// collection interval wins.
const retrySpacing = time.Minute

// metadataGate decides when a metadata event runs. A full run happens once per
// interval; between full runs only the databases whose last attempt failed are
// retried, no more often than retrySpacing (or the interval, if shorter), so a
// failing database neither waits a whole interval nor is hammered every tick.
// Databases that succeeded are not emitted twice. The clock is injected for tests.
type metadataGate struct {
	interval    time.Duration
	retryEvery  time.Duration
	now         func() time.Time
	started     bool
	lastFull    time.Time
	lastFailure time.Time
	pending     map[string]struct{}
}

func newMetadataGate(interval time.Duration, now func() time.Time) *metadataGate {
	return &metadataGate{
		interval:   interval,
		retryEvery: min(interval, retrySpacing),
		now:        now,
		pending:    map[string]struct{}{},
	}
}

// plan reports whether to run now, whether the run covers every database, and
// otherwise which databases to retry (sorted).
func (g *metadataGate) plan() (full bool, retry []string, due bool) {
	now := g.now()
	if !g.started || now.Sub(g.lastFull) >= g.interval {
		return true, nil, true
	}
	if len(g.pending) == 0 || now.Sub(g.lastFailure) < g.retryEvery {
		return false, nil, false
	}
	for db := range g.pending {
		retry = append(retry, db)
	}
	slices.Sort(retry)
	return false, retry, true
}

// fullRunStarted is called once the database list was obtained; a failure to
// list is not recorded, so it is retried at the next tick.
func (g *metadataGate) fullRunStarted() {
	g.started = true
	g.lastFull = g.now()
	clear(g.pending)
}

// record notes the outcome for one database. Pass ok for a success and for a
// failure that retrying cannot fix; those wait for the next full run.
func (g *metadataGate) record(database string, ok bool) {
	if ok {
		delete(g.pending, database)
		return
	}
	g.pending[database] = struct{}{}
	g.lastFailure = g.now()
}

// recordUnfinished marks a database that was never attempted, for example after
// cancellation. It is not a failure, so it does not delay the next attempt.
func (g *metadataGate) recordUnfinished(database string) {
	g.pending[database] = struct{}{}
}
