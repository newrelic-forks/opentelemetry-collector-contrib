// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package oracledbreceiver // import "github.com/open-telemetry/opentelemetry-collector-contrib/receiver/oracledbreceiver"

import (
	"slices"
	"time"
)

// maxRetrySpacing bounds how often a failed container, or a failed container listing, is
// retried between full runs.
const maxRetrySpacing = time.Minute

// metadataGate decides when a metadata event is collected. A full run happens once per
// interval. Between full runs only the containers whose last attempt failed are retried,
// no more often than the retry spacing, so what already succeeded is never emitted twice.
type metadataGate struct {
	interval time.Duration
	now      func() time.Time
	lastFull time.Time
	started  bool
	// listFailedAt is set when the container list could not be read for a full run.
	listFailedAt time.Time
	listFailed   bool
	// pending maps a container to the time of its last failed attempt.
	pending map[string]time.Time
}

func newMetadataGate(interval time.Duration, now func() time.Time) *metadataGate {
	return &metadataGate{interval: interval, now: now, pending: map[string]time.Time{}}
}

// spacing is the minimum time between two attempts after a failure.
func (g *metadataGate) spacing() time.Duration {
	return min(g.interval, maxRetrySpacing)
}

// plan reports whether a full run is due, or else which containers to retry (sorted).
func (g *metadataGate) plan() (full bool, retry []string) {
	now := g.now()
	if !g.started {
		if g.listFailed && now.Sub(g.listFailedAt) < g.spacing() {
			return false, nil
		}
		return true, nil
	}
	if now.Sub(g.lastFull) >= g.interval {
		return true, nil
	}
	for name, failedAt := range g.pending {
		if now.Sub(failedAt) >= g.spacing() {
			retry = append(retry, name)
		}
	}
	slices.Sort(retry)
	return false, retry
}

// fullRunStarted is called once the container list is known.
func (g *metadataGate) fullRunStarted() {
	g.started = true
	g.lastFull = g.now()
	g.listFailed = false
	clear(g.pending)
}

// listingFailed records that the container list could not be read for a full run.
func (g *metadataGate) listingFailed() {
	g.listFailed = true
	g.listFailedAt = g.now()
}

func (g *metadataGate) succeeded(container string) {
	delete(g.pending, container)
}

// failed schedules the container for a retry once the spacing has passed.
func (g *metadataGate) failed(container string) {
	g.pending[container] = g.now()
}

// failedPermanently is for errors a retry cannot fix; the container waits for the next full run.
func (g *metadataGate) failedPermanently(container string) {
	delete(g.pending, container)
}
