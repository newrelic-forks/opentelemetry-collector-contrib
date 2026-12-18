// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package oracledbreceiver

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap/zapcore"
)

var errNoGrant = errors.New("ORA-00942: table or view does not exist")

func scrapeTablesOnly(t *testing.T, s *oracleScraper) error {
	t.Helper()
	s.logsBuilderConfig.Events.DbServerViewMetadata.Enabled = false
	_, err := s.scrapeLogs(t.Context())
	return err
}

func TestRepeatedFailureObeysRetrySpacing(t *testing.T) {
	clock := newFakeClock()
	p := newScriptedProvider().
		on(containerListSQL, containerRows("3", "PDB_A"), nil).
		on(cdbTableQuerySQL(3), nil, errors.New("mounting"))
	s, _ := newMetadataScraper(t, p, clock, inCDBRoot())

	require.Error(t, scrapeTablesOnly(t, s))
	require.Len(t, p.callsMatching(cdbTableQuerySQL(3)), 1)

	clock.Advance(time.Second)
	require.NoError(t, scrapeTablesOnly(t, s))
	assert.Len(t, p.callsMatching(cdbTableQuerySQL(3)), 1, "no retry before the spacing has passed")

	clock.Advance(time.Minute - time.Second)
	require.Error(t, scrapeTablesOnly(t, s))
	assert.Len(t, p.callsMatching(cdbTableQuerySQL(3)), 2)

	clock.Advance(time.Second)
	require.NoError(t, scrapeTablesOnly(t, s))
	assert.Len(t, p.callsMatching(cdbTableQuerySQL(3)), 2, "the spacing restarts after every failed attempt")

	clock.Advance(time.Minute)
	require.Error(t, scrapeTablesOnly(t, s))
	assert.Len(t, p.callsMatching(cdbTableQuerySQL(3)), 3)
}

func TestRetrySpacingNeverExceedsTheCollectionInterval(t *testing.T) {
	clock := newFakeClock()
	p := newScriptedProvider().
		on(containerListSQL, containerRows("3", "PDB_A"), nil).
		on(cdbTableQuerySQL(3), nil, errors.New("mounting"))
	s, _ := newMetadataScraper(t, p, clock, inCDBRoot())
	s.tableGate = newMetadataGate(30*time.Second, clock.Now)

	require.Error(t, scrapeTablesOnly(t, s))
	clock.Advance(29 * time.Second)
	require.NoError(t, scrapeTablesOnly(t, s))
	assert.Len(t, p.callsMatching(cdbTableQuerySQL(3)), 1)
	clock.Advance(time.Second)
	_ = scrapeTablesOnly(t, s)
	assert.Len(t, p.callsMatching(cdbTableQuerySQL(3)), 2)
}

func TestListingFailureObeysRetrySpacing(t *testing.T) {
	clock := newFakeClock()
	p := newScriptedProvider().on(containerListSQL, nil, errors.New("boom"))
	s, _ := newMetadataScraper(t, p, clock, inCDBRoot())

	require.Error(t, scrapeTablesOnly(t, s))
	clock.Advance(time.Second)
	require.NoError(t, scrapeTablesOnly(t, s))
	assert.Len(t, p.callsMatching(containerListSQL), 1)
	clock.Advance(time.Minute)
	require.Error(t, scrapeTablesOnly(t, s))
	assert.Len(t, p.callsMatching(containerListSQL), 2)
}

func TestPermissionErrorIsNotRetriedUntilTheNextFullRun(t *testing.T) {
	clock := newFakeClock()
	p := newScriptedProvider().
		on(containerListSQL, containerRows("3", "PDB_A"), nil).
		on(cdbTableQuerySQL(3), nil, errNoGrant)
	s, _ := newMetadataScraper(t, p, clock, inCDBRoot())

	require.Error(t, scrapeTablesOnly(t, s))
	clock.Advance(5 * time.Minute)
	require.NoError(t, scrapeTablesOnly(t, s))
	assert.Len(t, p.callsMatching(cdbTableQuerySQL(3)), 1)

	clock.Advance(5 * time.Minute)
	require.Error(t, scrapeTablesOnly(t, s))
	assert.Len(t, p.callsMatching(cdbTableQuerySQL(3)), 2, "the next full run tries again")
}

func TestVersionGateIsNotRetriedWithinTheInterval(t *testing.T) {
	clock := newFakeClock()
	p := newScriptedProvider()
	s, observed := newMetadataScraper(t, p, clock)
	s.instanceInfo.dbVersion = "18.0.0.0.0"

	for range 5 {
		require.NoError(t, scrapeTablesOnly(t, s))
		clock.Advance(10 * time.Second)
	}
	assert.Len(t, warnings(observed), 1)
	clock.Advance(10 * time.Minute)
	require.NoError(t, scrapeTablesOnly(t, s))
	assert.Len(t, warnings(observed), 2)
}

func TestGrantProbeResultIsCachedForTheInterval(t *testing.T) {
	clock := newFakeClock()
	probe := probeSQL("CDB_PART_TABLES")
	p := newScriptedProvider().
		on(containerListSQL, containerRows("3", "PDB_A", "4", "PDB_B", "5", "PDB_C"), nil).
		on(cdbTableQuerySQL(3), nil, errNoGrant).
		on(cdbTableQuerySQL(4), nil, errNoGrant).
		on(cdbTableQuerySQL(5), nil, errNoGrant).
		on(probe, nil, errNoGrant)
	s, _ := newMetadataScraper(t, p, clock, inCDBRoot())

	err := scrapeTablesOnly(t, s)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "CDB_PART_TABLES")
	assert.Len(t, p.callsMatching(probe), 1, "three failing containers share one probe round")

	clock.Advance(10 * time.Minute)
	require.Error(t, scrapeTablesOnly(t, s))
	assert.Len(t, p.callsMatching(probe), 2, "the cache expires with the interval")
}

func TestSuccessAfterRetryClearsTheRetryState(t *testing.T) {
	clock := newFakeClock()
	attempts := 0
	p := newScriptedProvider().
		on(containerListSQL, containerRows("3", "PDB_A", "4", "PDB_B"), nil).
		onFunc(cdbTableQuerySQL(3), func(context.Context, ...any) ([]metricRow, error) {
			attempts++
			if attempts == 1 {
				return nil, errors.New("mounting")
			}
			return []metricRow{tableMetadataRow(map[string]string{"DB_NAMESPACE": "PDB_A"})}, nil
		}).
		on(cdbTableQuerySQL(4), []metricRow{tableMetadataRow(map[string]string{"DB_NAMESPACE": "PDB_B"})}, nil)
	s, _ := newMetadataScraper(t, p, clock, inCDBRoot())
	s.logsBuilderConfig.Events.DbServerViewMetadata.Enabled = false

	_, err := s.scrapeLogs(t.Context())
	require.Error(t, err)
	clock.Advance(time.Minute)
	logs, err := s.scrapeLogs(t.Context())
	require.NoError(t, err)
	assert.Equal(t, []string{"PDB_A"}, recordNamespaces(logs), "only the failed container is emitted by the retry")

	for range 3 {
		clock.Advance(time.Minute)
		logs, err = s.scrapeLogs(t.Context())
		require.NoError(t, err)
		assert.Empty(t, allRecords(logs))
	}
	assert.Equal(t, 2, attempts)
	assert.Len(t, p.callsMatching(cdbTableQuerySQL(4)), 1, "nothing that succeeded is queried or emitted again")
}

func TestRetryPendingContainerThatDisappearsIsForgottenAtDebug(t *testing.T) {
	clock := newFakeClock()
	listing := containerRows("3", "PDB_A", "4", "PDB_B")
	p := newScriptedProvider().
		onFunc(containerListSQL, func(context.Context, ...any) ([]metricRow, error) { return listing, nil }).
		on(cdbTableQuerySQL(3), nil, errors.New("mounting")).
		on(cdbTableQuerySQL(4), []metricRow{tableMetadataRow(nil)}, nil)
	s, observed := newMetadataScraper(t, p, clock, inCDBRoot())

	require.Error(t, scrapeTablesOnly(t, s))
	listing = containerRows("4", "PDB_B")
	clock.Advance(time.Minute)
	require.NoError(t, scrapeTablesOnly(t, s))

	clock.Advance(time.Minute)
	require.NoError(t, scrapeTablesOnly(t, s))
	assert.Len(t, p.callsMatching(cdbTableQuerySQL(3)), 1, "a container that is gone is no longer retried")
	var debugs []string
	for _, e := range observed.FilterLevelExact(zapcore.DebugLevel).All() {
		debugs = append(debugs, e.Message)
	}
	assert.Contains(t, debugs, "oracledbreceiver: dropping table metadata retry for a container that is no longer listed")
	assert.Empty(t, warnings(observed))
}

func TestEmptyContainerIsDebugWhenItsDictionaryIsVisible(t *testing.T) {
	p := newScriptedProvider().
		on(containerListSQL, containerRows("3", "PDB_A"), nil).
		on(cdbTableQuerySQL(3), nil, nil)
	s, observed := newMetadataScraper(t, p, newFakeClock(), inCDBRoot())

	require.NoError(t, scrapeTablesOnly(t, s))
	assert.Empty(t, warnings(observed), "a genuinely empty database is normal")
	assert.Len(t, p.callsMatching("SELECT 1 FROM CDB_USERS WHERE CON_ID = 3 AND ROWNUM = 1"), 1)
}

func TestEmptyContainerWarnsWhenItsRowsAreHidden(t *testing.T) {
	p := newScriptedProvider().
		on(containerListSQL, containerRows("3", "PDB_A"), nil).
		on(cdbTableQuerySQL(3), nil, nil).
		on("SELECT 1 FROM CDB_USERS WHERE CON_ID = 3 AND ROWNUM = 1", nil, nil)
	s, observed := newMetadataScraper(t, p, newFakeClock(), inCDBRoot())

	require.NoError(t, scrapeTablesOnly(t, s))
	warns := warnings(observed)
	require.Len(t, warns, 1)
	assert.Contains(t, warns[0].Message, "container-data attribute")
	assert.Equal(t, "PDB_A", warns[0].ContextMap()["container"])
}

func TestEmptySingleDatabaseIsDebug(t *testing.T) {
	p := newScriptedProvider().on(dbaTableQuerySQL, nil, nil)
	s, observed := newMetadataScraper(t, p, newFakeClock())

	require.NoError(t, scrapeTablesOnly(t, s))
	assert.Empty(t, warnings(observed))
	assert.Len(t, p.calls(), 1, "no visibility query on a single database")
}

// The gates must follow s.now, so replacing the clock after construction moves them too.
func TestGatesFollowTheScraperClock(t *testing.T) {
	clock := newFakeClock()
	s := &oracleScraper{
		now:              time.Now,
		tableMetadataCfg: TableMetadataCollection{CollectionInterval: time.Minute},
		viewMetadataCfg:  ViewMetadataCollection{CollectionInterval: time.Minute},
	}
	s.initMetadataGates()
	s.now = clock.Now

	s.tableGate.fullRunStarted()
	full, _ := s.tableGate.plan()
	assert.False(t, full)
	clock.Advance(time.Minute)
	full, _ = s.tableGate.plan()
	assert.True(t, full, "the gate has to read the injected clock")

	s.viewGate.fullRunStarted()
	clock.Advance(time.Minute)
	full, _ = s.viewGate.plan()
	assert.True(t, full)
}
