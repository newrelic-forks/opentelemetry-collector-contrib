// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package oracledbreceiver

import (
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fakeClock struct{ now time.Time }

func newFakeClock() *fakeClock {
	return &fakeClock{now: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time          { return c.now }
func (c *fakeClock) Advance(d time.Duration) { c.now = c.now.Add(d) }

func TestMetadataGateFirstCallIsFull(t *testing.T) {
	g := newMetadataGate(time.Minute, newFakeClock().Now)
	full, retry := g.plan()
	assert.True(t, full)
	assert.Empty(t, retry)
}

func TestMetadataGateSkipsWithinInterval(t *testing.T) {
	clock := newFakeClock()
	g := newMetadataGate(time.Minute, clock.Now)
	g.fullRunStarted()
	clock.Advance(time.Minute - time.Second)
	full, retry := g.plan()
	assert.False(t, full)
	assert.Empty(t, retry)
}

func TestMetadataGateFullAfterInterval(t *testing.T) {
	clock := newFakeClock()
	g := newMetadataGate(time.Minute, clock.Now)
	g.fullRunStarted()
	clock.Advance(time.Minute)
	full, _ := g.plan()
	assert.True(t, full)
}

func TestMetadataGateRetriesOnlyFailedContainers(t *testing.T) {
	clock := newFakeClock()
	g := newMetadataGate(10*time.Minute, clock.Now)
	g.fullRunStarted()
	g.failed("B")
	g.succeeded("A")
	clock.Advance(time.Minute)

	full, retry := g.plan()
	assert.False(t, full)
	assert.Equal(t, []string{"B"}, retry)

	g.succeeded("B")
	full, retry = g.plan()
	assert.False(t, full)
	assert.Empty(t, retry)
}

func TestMetadataGateRetryListSorted(t *testing.T) {
	clock := newFakeClock()
	g := newMetadataGate(10*time.Minute, clock.Now)
	g.fullRunStarted()
	for _, name := range []string{"C", "A", "B"} {
		g.failed(name)
	}
	clock.Advance(time.Minute)
	_, retry := g.plan()
	assert.Equal(t, []string{"A", "B", "C"}, retry)
}

func TestMetadataGateListingFailureRetriesNextTick(t *testing.T) {
	clock := newFakeClock()
	g := newMetadataGate(time.Minute, clock.Now)
	full, _ := g.plan()
	require.True(t, full)
	g.listingFailed()
	clock.Advance(time.Second)
	full, _ = g.plan()
	assert.False(t, full, "listing is retried no more often than the spacing")
	clock.Advance(time.Minute)
	full, _ = g.plan()
	assert.True(t, full)
}

func TestMetadataGateFullRunClearsStalePending(t *testing.T) {
	clock := newFakeClock()
	g := newMetadataGate(time.Minute, clock.Now)
	g.fullRunStarted()
	g.failed("B")
	clock.Advance(time.Minute)

	full, retry := g.plan()
	require.True(t, full)
	assert.Empty(t, retry)
	g.fullRunStarted()
	assert.Empty(t, g.pending)
}

func TestMetadataGateZeroIntervalAlwaysFull(t *testing.T) {
	g := newMetadataGate(0, newFakeClock().Now)
	g.fullRunStarted()
	full, _ := g.plan()
	assert.True(t, full)
	g.fullRunStarted()
	full, _ = g.plan()
	assert.True(t, full)
}

func TestMetadataGateRetrySpacing(t *testing.T) {
	clock := newFakeClock()
	g := newMetadataGate(10*time.Minute, clock.Now)
	g.fullRunStarted()
	g.failed("B")

	clock.Advance(maxRetrySpacing - time.Second)
	_, retry := g.plan()
	assert.Empty(t, retry)
	clock.Advance(time.Second)
	_, retry = g.plan()
	assert.Equal(t, []string{"B"}, retry)

	g.failed("B")
	_, retry = g.plan()
	assert.Empty(t, retry, "a new failure restarts the spacing")
}

func TestMetadataGateSpacingIsCappedByTheInterval(t *testing.T) {
	clock := newFakeClock()
	g := newMetadataGate(20*time.Second, clock.Now)
	assert.Equal(t, 20*time.Second, g.spacing())
	assert.Equal(t, maxRetrySpacing, newMetadataGate(time.Hour, clock.Now).spacing())
}

func TestMetadataGatePermanentFailureWaitsForTheNextFullRun(t *testing.T) {
	clock := newFakeClock()
	g := newMetadataGate(10*time.Minute, clock.Now)
	g.fullRunStarted()
	g.failed("B")
	g.failedPermanently("B")

	clock.Advance(5 * time.Minute)
	full, retry := g.plan()
	assert.False(t, full)
	assert.Empty(t, retry)
	clock.Advance(5 * time.Minute)
	full, _ = g.plan()
	assert.True(t, full)
}

// pendingNames lists the containers waiting for a retry.
func (g *metadataGate) pendingNames() []string {
	return slices.Sorted(maps.Keys(g.pending))
}
