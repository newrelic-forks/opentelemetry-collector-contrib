// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package postgresqlreceiver

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fakeClock struct{ t time.Time }

func newFakeClock() *fakeClock {
	return &fakeClock{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time { return c.t }

func (c *fakeClock) Advance(d time.Duration) { c.t = c.t.Add(d) }

func TestMetadataGateFirstCallIsFullRun(t *testing.T) {
	g := newMetadataGate(time.Minute, newFakeClock().Now)
	full, retry, due := g.plan()
	assert.True(t, due)
	assert.True(t, full)
	assert.Empty(t, retry)
}

func TestMetadataGateSkipsBeforeInterval(t *testing.T) {
	clock := newFakeClock()
	g := newMetadataGate(time.Minute, clock.Now)
	g.fullRunStarted()
	clock.Advance(time.Minute - time.Second)
	_, _, due := g.plan()
	assert.False(t, due)
}

func TestMetadataGateRunsAtInterval(t *testing.T) {
	clock := newFakeClock()
	g := newMetadataGate(time.Minute, clock.Now)
	g.fullRunStarted()
	clock.Advance(time.Minute)
	full, _, due := g.plan()
	assert.True(t, due)
	assert.True(t, full)
}

func TestMetadataGateRetriesOnlyFailedDatabases(t *testing.T) {
	clock := newFakeClock()
	g := newMetadataGate(time.Hour, clock.Now)
	g.fullRunStarted()
	g.record("a", true)
	g.record("c", false)
	g.record("b", false)
	clock.Advance(time.Minute)

	full, retry, due := g.plan()
	assert.True(t, due)
	assert.False(t, full)
	assert.Equal(t, []string{"b", "c"}, retry)
}

func TestMetadataGateRetrySpacing(t *testing.T) {
	clock := newFakeClock()
	g := newMetadataGate(time.Hour, clock.Now)
	g.fullRunStarted()
	g.record("a", false)

	// Not due right after a failure, nor just before the spacing elapses.
	_, _, due := g.plan()
	assert.False(t, due)
	clock.Advance(retrySpacing - time.Second)
	_, _, due = g.plan()
	assert.False(t, due)

	// A repeated failure restarts the spacing.
	clock.Advance(time.Second)
	_, retry, due := g.plan()
	require.True(t, due)
	assert.Equal(t, []string{"a"}, retry)
	g.record("a", false)
	_, _, due = g.plan()
	assert.False(t, due)
	clock.Advance(retrySpacing)
	_, retry, due = g.plan()
	assert.True(t, due)
	assert.Equal(t, []string{"a"}, retry)
}

func TestMetadataGateRetrySpacingNeverExceedsInterval(t *testing.T) {
	clock := newFakeClock()
	g := newMetadataGate(10*time.Second, clock.Now)
	g.fullRunStarted()
	g.record("a", false)
	clock.Advance(10 * time.Second)
	full, _, due := g.plan()
	assert.True(t, due)
	assert.True(t, full)
}

func TestMetadataGateUnfinishedDatabasesRetryAtNextTick(t *testing.T) {
	g := newMetadataGate(time.Hour, newFakeClock().Now)
	g.fullRunStarted()
	g.recordUnfinished("a")
	_, retry, due := g.plan()
	assert.True(t, due)
	assert.Equal(t, []string{"a"}, retry)
}

func TestMetadataGateFailedDatabaseNotRetriedOnceRecovered(t *testing.T) {
	g := newMetadataGate(time.Hour, newFakeClock().Now)
	g.fullRunStarted()
	g.record("a", false)
	g.record("a", true)

	_, _, due := g.plan()
	assert.False(t, due)
}

func TestMetadataGateListFailureRetriesNextTick(t *testing.T) {
	clock := newFakeClock()
	g := newMetadataGate(time.Hour, clock.Now)
	// The database list failed, so fullRunStarted was never called.
	_, _, _ = g.plan()
	clock.Advance(time.Second)
	full, _, due := g.plan()
	assert.True(t, due)
	assert.True(t, full)
}

func TestMetadataGateZeroIntervalAlwaysDue(t *testing.T) {
	g := newMetadataGate(0, newFakeClock().Now)
	g.fullRunStarted()
	full, _, due := g.plan()
	assert.True(t, due)
	assert.True(t, full)
}

func TestMetadataGateFullRunClearsPending(t *testing.T) {
	clock := newFakeClock()
	g := newMetadataGate(time.Minute, clock.Now)
	g.fullRunStarted()
	g.record("a", false)
	clock.Advance(time.Minute)
	full, retry, _ := g.plan()
	assert.True(t, full)
	assert.Empty(t, retry)
	g.fullRunStarted()
	_, _, due := g.plan()
	assert.False(t, due)
}
