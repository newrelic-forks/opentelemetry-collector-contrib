// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package oracledbreceiver

import (
	"context"
	"errors"
	"maps"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/scraper/scrapererror"
)

func tableViewMetadataRow(overrides map[string]string) metricRow {
	row := metricRow{
		"SCHEMA_NAME":  "TESTAPP",
		"VIEW_NAME":    "CUSTOMER_ORDER_SUMMARY",
		"DB_NAMESPACE": "ORCLPDB1",
		"COLUMNS_JSON": `[{"name":"USER_ID","data_type":"NUMBER","data_length":22,"nullable":"N"}]`,
		"DEFINITION":   "SELECT user_id FROM orders",
	}
	maps.Copy(row, overrides)
	return row
}

func scrapeViews(t *testing.T, s *oracleScraper) (plog.Logs, error) {
	t.Helper()
	s.logsBuilderConfig.Events.DbServerTableMetadata.Enabled = false
	return s.scrapeLogs(t.Context())
}

func manyViewRows(n int, namespace string) []metricRow {
	rows := make([]metricRow, 0, n)
	for i := range n {
		rows = append(rows, tableViewMetadataRow(map[string]string{
			"VIEW_NAME":    "V_" + string(rune('A'+i%26)) + string(rune('A'+i/26%26)) + string(rune('A'+i/676)),
			"DB_NAMESPACE": namespace,
		}))
	}
	return rows
}

func TestScrapeViewMetadata(t *testing.T) {
	p := newScriptedProvider().on(dbaViewQuerySQL, []metricRow{tableViewMetadataRow(nil)}, nil)
	s, _ := newMetadataScraper(t, p, newFakeClock())

	logs, err := scrapeViews(t, s)
	require.NoError(t, err)

	require.Equal(t, 1, logs.ResourceLogs().Len())
	records := allRecords(logs)
	require.Len(t, records, 1)
	record := records[0]
	assert.Equal(t, "db.server.view_metadata", record.EventName())
	attrs := record.Attributes().AsRaw()
	assert.Equal(t, "TESTAPP", attrs["oracledb.table.schema.name"])
	assert.Equal(t, "CUSTOMER_ORDER_SUMMARY", attrs["oracledb.table.name"])
	assert.Equal(t, "ORCLPDB1", attrs["db.namespace"])
	assert.Equal(t, dbSystemNameVal, attrs["db.system.name"])

	definition, ok := record.Attributes().Get("oracledb.view.definition")
	require.True(t, ok)
	assert.Equal(t, "SELECT user_id FROM orders", definition.Str())

	columns, ok := record.Attributes().Get("oracledb.table.columns")
	require.True(t, ok)
	assert.Equal(t, 1, columns.Slice().Len())
}

func TestViewMetadataNullDefinitionIsEmpty(t *testing.T) {
	p := newScriptedProvider().on(dbaViewQuerySQL, []metricRow{tableViewMetadataRow(map[string]string{"DEFINITION": "", "COLUMNS_JSON": ""})}, nil)
	s, _ := newMetadataScraper(t, p, newFakeClock())

	logs, err := scrapeViews(t, s)
	require.NoError(t, err)
	records := allRecords(logs)
	require.Len(t, records, 1)
	definition, ok := records[0].Attributes().Get("oracledb.view.definition")
	require.True(t, ok)
	assert.Empty(t, definition.Str())
}

func TestViewMetadataEmptyIsQuiet(t *testing.T) {
	p := newScriptedProvider().on(dbaViewQuerySQL, nil, nil)
	s, observed := newMetadataScraper(t, p, newFakeClock())

	logs, err := scrapeViews(t, s)
	require.NoError(t, err)
	assert.Empty(t, allRecords(logs))
	assert.Empty(t, warnings(observed))
}

func TestViewMetadataBadColumnsJSON(t *testing.T) {
	rows := []metricRow{tableViewMetadataRow(map[string]string{"COLUMNS_JSON": "{nope"}), tableViewMetadataRow(map[string]string{"VIEW_NAME": "OK"})}
	p := newScriptedProvider().on(dbaViewQuerySQL, rows, nil)
	s, _ := newMetadataScraper(t, p, newFakeClock())
	s.instanceInfo.pdbName = "PDB1"

	logs, err := scrapeViews(t, s)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "COLUMNS_JSON")
	assert.Contains(t, err.Error(), `"PDB1"`)
	assert.Len(t, allRecords(logs), 1)
}

func TestViewMetadataQueryErrorIsolation(t *testing.T) {
	boom := errors.New("boom")
	p := newScriptedProvider().
		on(containerListSQL, containerRows("3", "PDB_A", "4", "PDB_B"), nil).
		on(cdbViewQuerySQL(3), nil, boom).
		on(cdbViewQuerySQL(4), []metricRow{tableViewMetadataRow(map[string]string{"DB_NAMESPACE": "PDB_B"})}, nil)
	s, _ := newMetadataScraper(t, p, newFakeClock(), inCDBRoot())

	logs, err := scrapeViews(t, s)
	require.ErrorContains(t, err, boom.Error())
	assert.True(t, scrapererror.IsPartialScrapeError(err))
	assert.Contains(t, err.Error(), `view metadata for container "PDB_A"`)
	assert.Equal(t, []string{"PDB_B"}, recordNamespaces(logs))
}

func TestViewMetadataMissingGrantNamesView(t *testing.T) {
	p := newScriptedProvider().
		on(containerListSQL, containerRows("3", "PDB_A"), nil).
		on(cdbViewQuerySQL(3), nil, errors.New("ORA-00942: table or view does not exist")).
		on("SELECT 1 FROM CDB_VIEWS WHERE ROWNUM = 1", nil, errors.New("ORA-00942: table or view does not exist"))
	s, _ := newMetadataScraper(t, p, newFakeClock(), inCDBRoot())

	_, err := scrapeViews(t, s)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "CDB_VIEWS")
	assert.NotContains(t, err.Error(), "CDB_PART_TABLES", "only the views the view query reads are probed")
}

func TestViewMetadataAsksForCapPlusOneAndCapsPerContainer(t *testing.T) {
	p := newScriptedProvider().
		on(containerListSQL, containerRows("3", "PDB_A", "4", "PDB_B"), nil).
		on(cdbViewQuerySQL(3), manyViewRows(1001, "PDB_A"), nil).
		on(cdbViewQuerySQL(4), manyViewRows(5, "PDB_B"), nil)
	s, observed := newMetadataScraper(t, p, newFakeClock(), inCDBRoot())

	logs, err := scrapeViews(t, s)
	require.NoError(t, err)
	counts := map[string]int{}
	for _, ns := range recordNamespaces(logs) {
		counts[ns]++
	}
	assert.Equal(t, map[string]int{"PDB_A": 1000, "PDB_B": 5}, counts)
	for _, id := range []int{3, 4} {
		calls := p.callsMatching(cdbViewQuerySQL(id))
		require.Len(t, calls, 1)
		assert.Equal(t, []any{int64(1001)}, calls[0].args)
	}
	warns := warnings(observed)
	require.Len(t, warns, 1)
	assert.Equal(t, "PDB_A", warns[0].ContextMap()["container"])
	assert.EqualValues(t, 1000, warns[0].ContextMap()["cap"])
}

func TestViewMetadataCancelStopsBeforeNextContainer(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	p := newScriptedProvider().
		on(containerListSQL, containerRows("3", "PDB_A", "4", "PDB_B"), nil).
		onFunc(cdbViewQuerySQL(3), func(context.Context, ...any) ([]metricRow, error) {
			cancel()
			return []metricRow{tableViewMetadataRow(nil)}, nil
		}).
		on(cdbViewQuerySQL(4), []metricRow{tableViewMetadataRow(nil)}, nil)
	s, _ := newMetadataScraper(t, p, newFakeClock(), inCDBRoot())
	s.logsBuilderConfig.Events.DbServerTableMetadata.Enabled = false

	_, err := s.scrapeLogs(ctx)
	require.ErrorContains(t, err, context.Canceled.Error())
	assert.Empty(t, p.callsMatching(cdbViewQuerySQL(4)))
}

func TestViewMetadataQueryTimeoutAppliesPerQuery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newScriptedProvider().
			on(containerListSQL, containerRows("3", "PDB_A", "4", "PDB_B"), nil).
			onFunc(cdbViewQuerySQL(3), func(ctx context.Context, _ ...any) ([]metricRow, error) {
				<-ctx.Done()
				return nil, ctx.Err()
			}).
			on(cdbViewQuerySQL(4), []metricRow{tableViewMetadataRow(map[string]string{"DB_NAMESPACE": "PDB_B"})}, nil)
		s, _ := newMetadataScraper(t, p, newFakeClock(), inCDBRoot())
		s.viewMetadataCfg.QueryTimeout = 15 * time.Second

		logs, err := scrapeViews(t, s)
		require.ErrorContains(t, err, context.DeadlineExceeded.Error())
		assert.Equal(t, []string{"PDB_B"}, recordNamespaces(logs))
	})
}

func TestViewMetadataVersionGate(t *testing.T) {
	p := newScriptedProvider().on(dbaViewQuerySQL, []metricRow{tableViewMetadataRow(nil)}, nil)
	s, observed := newMetadataScraper(t, p, newFakeClock())
	s.instanceInfo.dbVersion = "12.2.0.1.0"

	logs, err := scrapeViews(t, s)
	require.NoError(t, err)
	assert.Empty(t, allRecords(logs))
	assert.Empty(t, p.calls())
	assert.Len(t, warnings(observed), 1)
}

func TestViewMetadataUsesItsOwnGate(t *testing.T) {
	clock := newFakeClock()
	p := newScriptedProvider().
		on(dbaTableQuerySQL, []metricRow{tableMetadataRow(nil)}, nil).
		on(dbaViewQuerySQL, []metricRow{tableViewMetadataRow(nil)}, nil)
	s, _ := newMetadataScraper(t, p, clock)
	s.tableGate = newMetadataGate(5*time.Minute, clock.Now)
	s.viewGate = newMetadataGate(10*time.Minute, clock.Now)

	_, err := s.scrapeLogs(t.Context())
	require.NoError(t, err)
	clock.Advance(6 * time.Minute)
	_, err = s.scrapeLogs(t.Context())
	require.NoError(t, err)

	assert.Len(t, p.callsMatching(dbaTableQuerySQL), 2)
	assert.Len(t, p.callsMatching(dbaViewQuerySQL), 1)
}

func TestBuildViewMetadataSQL(t *testing.T) {
	tests := []struct {
		name     string
		useCDB   bool
		wantView string
	}{
		{name: "CDB root uses CDB_VIEWS", useCDB: true, wantView: "CDB_VIEWS"},
		{name: "non-root uses DBA_VIEWS", useCDB: false, wantView: "DBA_VIEWS"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			scrpr := oracleScraper{useCDBTableMetadataViews: test.useCDB}
			got := scrpr.buildViewMetadataSQL()
			assert.Contains(t, got, test.wantView)
			// TEXT_VC, not the legacy LONG-typed TEXT column.
			assert.Contains(t, got, "TEXT_VC")
		})
	}
}
