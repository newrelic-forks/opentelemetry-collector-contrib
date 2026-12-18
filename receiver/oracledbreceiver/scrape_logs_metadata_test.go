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
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/scraper/scrapererror"
)

func TestScrapeLogsSkipsWithinInterval(t *testing.T) {
	clock := newFakeClock()
	p := newScriptedProvider().on(dbaTableQuerySQL, []metricRow{tableMetadataRow(nil)}, nil)
	s, _ := newMetadataScraper(t, p, clock)
	s.logsBuilderConfig.Events.DbServerViewMetadata.Enabled = false

	logs, err := s.scrapeLogs(t.Context())
	require.NoError(t, err)
	assert.Len(t, allRecords(logs), 1)

	clock.Advance(10*time.Minute - time.Second)
	logs, err = s.scrapeLogs(t.Context())
	require.NoError(t, err)
	assert.Empty(t, allRecords(logs))
	assert.Len(t, p.calls(), 1)

	clock.Advance(time.Second)
	logs, err = s.scrapeLogs(t.Context())
	require.NoError(t, err)
	assert.Len(t, allRecords(logs), 1)
	assert.Len(t, p.calls(), 2)
}

func TestScrapeLogsFailedRunRetriesAfterTheSpacing(t *testing.T) {
	clock := newFakeClock()
	listings := 0
	p := newScriptedProvider().
		onFunc(containerListSQL, func(context.Context, ...any) ([]metricRow, error) {
			listings++
			if listings == 1 {
				return nil, errors.New("listing failed")
			}
			return containerRows("3", "PDB_A"), nil
		}).
		on(cdbTableQuerySQL(3), []metricRow{tableMetadataRow(map[string]string{"DB_NAMESPACE": "PDB_A"})}, nil)
	s, _ := newMetadataScraper(t, p, clock, inCDBRoot())
	s.logsBuilderConfig.Events.DbServerViewMetadata.Enabled = false

	_, err := s.scrapeLogs(t.Context())
	require.Error(t, err)

	clock.Advance(time.Minute)
	logs, err := s.scrapeLogs(t.Context())
	require.NoError(t, err)
	assert.Equal(t, []string{"PDB_A"}, recordNamespaces(logs))
}

func TestScrapeLogsPartialFailureRetriesOnlyFailedContainer(t *testing.T) {
	clock := newFakeClock()
	attemptsOnA := 0
	p := newScriptedProvider().
		on(containerListSQL, containerRows("3", "PDB_A", "4", "PDB_B"), nil).
		onFunc(cdbTableQuerySQL(3), func(context.Context, ...any) ([]metricRow, error) {
			attemptsOnA++
			if attemptsOnA == 1 {
				return nil, errors.New("mounting")
			}
			return []metricRow{tableMetadataRow(map[string]string{"DB_NAMESPACE": "PDB_A"})}, nil
		}).
		on(cdbTableQuerySQL(4), []metricRow{tableMetadataRow(map[string]string{"DB_NAMESPACE": "PDB_B"})}, nil)
	s, _ := newMetadataScraper(t, p, clock, inCDBRoot())
	s.logsBuilderConfig.Events.DbServerViewMetadata.Enabled = false

	logs, err := s.scrapeLogs(t.Context())
	require.Error(t, err)
	assert.Equal(t, []string{"PDB_B"}, recordNamespaces(logs))

	clock.Advance(time.Minute)
	logs, err = s.scrapeLogs(t.Context())
	require.NoError(t, err)
	assert.Equal(t, []string{"PDB_A"}, recordNamespaces(logs), "the container that already succeeded is not emitted again")
	assert.Len(t, p.callsMatching(cdbTableQuerySQL(4)), 1)

	clock.Advance(10 * time.Minute)
	logs, err = s.scrapeLogs(t.Context())
	require.NoError(t, err)
	assert.Equal(t, []string{"PDB_A", "PDB_B"}, recordNamespaces(logs))
}

func TestScrapeLogsRowErrorsAreNotRetried(t *testing.T) {
	clock := newFakeClock()
	p := newScriptedProvider().on(dbaTableQuerySQL, []metricRow{tableMetadataRow(map[string]string{"COLUMNS_JSON": "{not json"})}, nil)
	s, _ := newMetadataScraper(t, p, clock)
	s.logsBuilderConfig.Events.DbServerViewMetadata.Enabled = false

	_, err := s.scrapeLogs(t.Context())
	require.Error(t, err)
	clock.Advance(time.Second)
	_, err = s.scrapeLogs(t.Context())
	require.NoError(t, err)
	assert.Len(t, p.calls(), 1)
}

func TestScrapeLogsMetadataErrorKeepsOtherRecords(t *testing.T) {
	p := newScriptedProvider().
		on(containerListSQL, containerRows("3", "PDB_A", "4", "PDB_B"), nil).
		on(cdbTableQuerySQL(3), nil, errors.New("boom")).
		on(cdbTableQuerySQL(4), []metricRow{tableMetadataRow(map[string]string{"DB_NAMESPACE": "PDB_B"})}, nil)
	s, _ := newMetadataScraper(t, p, newFakeClock(), inCDBRoot())
	s.logsBuilderConfig.Events.DbServerViewMetadata.Enabled = false

	logs, err := s.scrapeLogs(t.Context())
	require.Error(t, err)
	assert.True(t, scrapererror.IsPartialScrapeError(err), "a plain error would make the controller drop every record")
	assert.Equal(t, []string{"PDB_B"}, recordNamespaces(logs))
}

func TestScrapeLogsMetadataTimestampUsesInjectedClock(t *testing.T) {
	clock := newFakeClock()
	p := newScriptedProvider().on(dbaTableQuerySQL, []metricRow{tableMetadataRow(nil)}, nil)
	s, _ := newMetadataScraper(t, p, clock)
	s.logsBuilderConfig.Events.DbServerViewMetadata.Enabled = false

	logs, err := s.scrapeLogs(t.Context())
	require.NoError(t, err)
	records := allRecords(logs)
	require.Len(t, records, 1)
	assert.Equal(t, pcommon.NewTimestampFromTime(clock.Now()), records[0].Timestamp())
}

func TestScrapeLogsEventsDisabledNoQueries(t *testing.T) {
	p := newScriptedProvider()
	s, _ := newMetadataScraper(t, p, newFakeClock())
	s.logsBuilderConfig.Events.DbServerTableMetadata.Enabled = false
	s.logsBuilderConfig.Events.DbServerViewMetadata.Enabled = false

	logs, err := s.scrapeLogs(t.Context())
	require.NoError(t, err)
	assert.Empty(t, allRecords(logs))
	assert.Empty(t, p.calls())
}
