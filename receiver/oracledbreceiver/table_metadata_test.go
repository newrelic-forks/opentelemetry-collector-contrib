// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package oracledbreceiver

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/scraper/scrapererror"
)

// newSingleDatabaseScraper answers the DBA_* table query with rows and disables the view event.
func newSingleDatabaseScraper(t *testing.T, rows []metricRow) *oracleScraper {
	t.Helper()
	p := newScriptedProvider().on(dbaTableQuerySQL, rows, nil)
	s, _ := newMetadataScraper(t, p, newFakeClock())
	s.logsBuilderConfig.Events.DbServerViewMetadata.Enabled = false
	return s
}

func allRecords(logs plog.Logs) []plog.LogRecord {
	var out []plog.LogRecord
	for i := 0; i < logs.ResourceLogs().Len(); i++ {
		scopes := logs.ResourceLogs().At(i).ScopeLogs()
		for j := 0; j < scopes.Len(); j++ {
			recs := scopes.At(j).LogRecords()
			for k := 0; k < recs.Len(); k++ {
				out = append(out, recs.At(k))
			}
		}
	}
	return out
}

func recordNamespaces(logs plog.Logs) []string {
	var out []string
	for _, r := range allRecords(logs) {
		v, _ := r.Attributes().Get("db.namespace")
		out = append(out, v.Str())
	}
	return out
}

func manyTableRows(n int, namespace string) []metricRow {
	rows := make([]metricRow, 0, n)
	for i := range n {
		rows = append(rows, tableMetadataRow(map[string]string{
			"TABLE_NAME":   fmt.Sprintf("T_%04d", i),
			"DB_NAMESPACE": namespace,
		}))
	}
	return rows
}

func scrapeTables(t *testing.T, s *oracleScraper) (plog.Logs, error) {
	t.Helper()
	s.logsBuilderConfig.Events.DbServerViewMetadata.Enabled = false
	return s.scrapeLogs(t.Context())
}

func tableMetadataRow(overrides map[string]string) metricRow {
	row := metricRow{
		"SCHEMA_NAME":  "TESTAPP",
		"TABLE_NAME":   "ORDERS",
		"DB_NAMESPACE": "ORCLPDB1",
		"COLUMNS_JSON": `[{"name":"ID","data_type":"NUMBER","data_length":22,"nullable":"N"},` +
			`{"name":"USER_ID","data_type":"NUMBER","data_length":22,"nullable":"N"}]`,
		"INDEXES_JSON": `[{"name":"SYS_C008748","index_type":"NORMAL","uniqueness":"UNIQUE","column_names":"ID"}]`,
		"FOREIGN_KEYS_JSON": `[{"name":"SYS_C008749","column_names":"USER_ID","referenced_schema":"TESTAPP",` +
			`"referenced_table_name":"USERS","referenced_column_names":"ID","delete_rule":"NO ACTION"}]`,
		"PARTITIONS_JSON":      "[]",
		"IS_MATERIALIZED_VIEW": "N",
	}
	maps.Copy(row, overrides)
	return row
}

func TestScrapeTableMetadata(t *testing.T) {
	rows := []metricRow{tableMetadataRow(nil)}
	s := newSingleDatabaseScraper(t, rows)
	s.logsBuilderConfig.Events.DbServerViewMetadata.Enabled = false

	logs, err := s.scrapeLogs(t.Context())
	require.NoError(t, err)

	require.Equal(t, 1, logs.ResourceLogs().Len())
	records := logs.ResourceLogs().At(0).ScopeLogs().At(0).LogRecords()
	require.Equal(t, 1, records.Len())
	record := records.At(0)
	assert.Equal(t, "db.server.table_metadata", record.EventName())

	name, ok := record.Attributes().Get("oracledb.table.name")
	require.True(t, ok)
	assert.Equal(t, "ORDERS", name.Str())

	columns, ok := record.Attributes().Get("oracledb.table.columns")
	require.True(t, ok)
	assert.Equal(t, 2, columns.Slice().Len())
	_, hasDefault := columns.Slice().At(0).Map().Get("default")
	assert.False(t, hasDefault, "default is omitted: DBA_TAB_COLUMNS.DATA_DEFAULT is Oracle's LONG type, which JSON_OBJECT cannot serialize (ORA-40654)")

	indexes, ok := record.Attributes().Get("oracledb.table.indexes")
	require.True(t, ok)
	require.Equal(t, 1, indexes.Slice().Len())

	foreignKeys, ok := record.Attributes().Get("oracledb.table.foreign_keys")
	require.True(t, ok)
	require.Equal(t, 1, foreignKeys.Slice().Len())
	fkColumns, ok := foreignKeys.Slice().At(0).Map().Get("column_names")
	require.True(t, ok)
	assert.Equal(t, "USER_ID", fkColumns.Str())

	partitions, ok := record.Attributes().Get("oracledb.table.partitions")
	require.True(t, ok)
	assert.Equal(t, 0, partitions.Slice().Len(), "an unpartitioned table reports an empty partitions list, not an omitted attribute")

	isMV, ok := record.Attributes().Get("oracledb.table.is_materialized_view")
	require.True(t, ok)
	assert.False(t, isMV.Bool(), "an ordinary table must not be reported as a materialized view")
}

// A materialized view's backing segment is a real row in DBA_TABLES -- Oracle
// implements materialized views as a table plus a refresh mechanism -- so without
// this flag it would be indistinguishable from an ordinary base table.
func TestScrapeTableMetadataFlagsMaterializedViews(t *testing.T) {
	rows := []metricRow{tableMetadataRow(map[string]string{
		"TABLE_NAME":           "SALES_SUMMARY_MV",
		"IS_MATERIALIZED_VIEW": "Y",
	})}
	s := newSingleDatabaseScraper(t, rows)
	s.logsBuilderConfig.Events.DbServerViewMetadata.Enabled = false

	logs, err := s.scrapeLogs(t.Context())
	require.NoError(t, err)

	record := logs.ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0)
	isMV, ok := record.Attributes().Get("oracledb.table.is_materialized_view")
	require.True(t, ok)
	assert.True(t, isMV.Bool())
}

// A partitioned table reports its partitioning scheme as a single summary entry:
// Oracle's DBA_PART_TABLES/DBA_TAB_PARTITIONS model partition detail per-partition,
// but table_metadata surfaces only the partitioning strategy, matching the
// summary-level granularity already used elsewhere for partitioned tables.
func TestScrapeTableMetadataReportsPartitioningScheme(t *testing.T) {
	rows := []metricRow{tableMetadataRow(map[string]string{
		"TABLE_NAME": "SALES_LOG",
		"PARTITIONS_JSON": `[{"partitioning_type":"RANGE","subpartitioning_type":"NONE",` +
			`"partition_count":3,"partition_key_columns":"SALE_DATE"}]`,
	})}
	s := newSingleDatabaseScraper(t, rows)
	s.logsBuilderConfig.Events.DbServerViewMetadata.Enabled = false

	logs, err := s.scrapeLogs(t.Context())
	require.NoError(t, err)

	record := logs.ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0)
	partitions, ok := record.Attributes().Get("oracledb.table.partitions")
	require.True(t, ok)
	require.Equal(t, 1, partitions.Slice().Len())

	entry := partitions.Slice().At(0).Map()
	partitioningType, ok := entry.Get("partitioning_type")
	require.True(t, ok)
	assert.Equal(t, "RANGE", partitioningType.Str())

	subpartitioningType, ok := entry.Get("subpartitioning_type")
	require.True(t, ok)
	assert.Equal(t, "NONE", subpartitioningType.Str())

	partitionCount, ok := entry.Get("partition_count")
	require.True(t, ok)
	assert.Equal(t, int64(3), partitionCount.Int())

	keyColumns, ok := entry.Get("partition_key_columns")
	require.True(t, ok)
	assert.Equal(t, "SALE_DATE", keyColumns.Str())
}

// A table with no indexes or foreign keys has the query's COALESCE turn SQL NULL into
// the literal text "[]", which must be reported as an empty list, not a parse error.
func TestScrapeTableMetadataHandlesEmptyNestedData(t *testing.T) {
	rows := []metricRow{tableMetadataRow(map[string]string{
		"TABLE_NAME": "LOOKUP", "INDEXES_JSON": "[]", "FOREIGN_KEYS_JSON": "[]",
	})}
	s := newSingleDatabaseScraper(t, rows)
	s.logsBuilderConfig.Events.DbServerViewMetadata.Enabled = false

	logs, err := s.scrapeLogs(t.Context())
	require.NoError(t, err)

	record := logs.ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0)
	indexes, ok := record.Attributes().Get("oracledb.table.indexes")
	require.True(t, ok)
	assert.Equal(t, 0, indexes.Slice().Len())

	foreignKeys, ok := record.Attributes().Get("oracledb.table.foreign_keys")
	require.True(t, ok)
	assert.Equal(t, 0, foreignKeys.Slice().Len())
}

func TestTableMetadataSuccessOneRecordPerTable(t *testing.T) {
	p := newScriptedProvider().
		on(containerListSQL, containerRows("3", "PDB_A", "4", "PDB_B"), nil).
		on(cdbTableQuerySQL(3), []metricRow{tableMetadataRow(map[string]string{"DB_NAMESPACE": "PDB_A"})}, nil).
		on(cdbTableQuerySQL(4), []metricRow{tableMetadataRow(map[string]string{"DB_NAMESPACE": "PDB_B"})}, nil)
	s, _ := newMetadataScraper(t, p, newFakeClock(), inCDBRoot())

	logs, err := scrapeTables(t, s)
	require.NoError(t, err)
	assert.Equal(t, []string{"PDB_A", "PDB_B"}, recordNamespaces(logs))

	attrs := allRecords(logs)[0].Attributes().AsRaw()
	assert.Equal(t, "TESTAPP", attrs["oracledb.table.schema.name"])
	assert.Equal(t, "ORDERS", attrs["oracledb.table.name"])
	assert.Equal(t, dbSystemNameVal, attrs["db.system.name"])
}

func TestTableMetadataEmptyCDBRootWarnsOnceAboutContainerData(t *testing.T) {
	p := newScriptedProvider().
		on(containerListSQL, containerRows("1", "CDB$ROOT"), nil).
		on(cdbTableQuerySQL(1), nil, nil)
	clock := newFakeClock()
	s, observed := newMetadataScraper(t, p, clock, inCDBRoot())

	_, err := scrapeTables(t, s)
	require.NoError(t, err)
	warns := warnings(observed)
	require.Len(t, warns, 1)
	assert.Contains(t, warns[0].Message, "CONTAINER_DATA")
	assert.Contains(t, warns[0].Message, "README")

	// A later full run does not repeat the warning.
	clock.Advance(11 * time.Minute)
	_, err = scrapeTables(t, s)
	require.NoError(t, err)
	assert.Len(t, p.callsMatching(containerListSQL), 2)
	assert.Len(t, warnings(observed), 1)
}

func TestMetadataRootOnlyWarningIsSharedByTablesAndViews(t *testing.T) {
	p := newScriptedProvider().
		on(containerListSQL, containerRows("1", "CDB$ROOT"), nil).
		on(cdbTableQuerySQL(1), nil, nil)
	s, observed := newMetadataScraper(t, p, newFakeClock(), inCDBRoot())

	_, _ = s.scrapeLogs(t.Context())
	var rootOnly int
	for _, w := range warnings(observed) {
		if strings.Contains(w.Message, "CONTAINER_DATA") {
			rootOnly++
		}
	}
	assert.Equal(t, 1, rootOnly)
}

func TestTableMetadataPluggableDatabaseListedIsNotAWarning(t *testing.T) {
	p := newScriptedProvider().
		on(containerListSQL, containerRows("1", "CDB$ROOT", "3", "PDB_A"), nil).
		on(cdbTableQuerySQL(1), nil, nil).
		on(cdbTableQuerySQL(3), nil, nil)
	s, observed := newMetadataScraper(t, p, newFakeClock(), inCDBRoot())

	_, err := scrapeTables(t, s)
	require.NoError(t, err)
	for _, w := range warnings(observed) {
		assert.NotContains(t, w.Message, "CONTAINER_DATA")
	}
}

func TestTableMetadataNullColumnsBecomeEmpty(t *testing.T) {
	row := tableMetadataRow(map[string]string{
		"COLUMNS_JSON": "", "INDEXES_JSON": "", "FOREIGN_KEYS_JSON": "", "PARTITIONS_JSON": "",
	})
	s := newSingleDatabaseScraper(t, []metricRow{row})

	logs, err := s.scrapeLogs(t.Context())
	require.NoError(t, err)
	recs := allRecords(logs)
	require.Len(t, recs, 1)
	for _, key := range []string{"oracledb.table.columns", "oracledb.table.indexes", "oracledb.table.foreign_keys", "oracledb.table.partitions"} {
		v, ok := recs[0].Attributes().Get(key)
		require.True(t, ok, key)
		assert.Equal(t, 0, v.Slice().Len(), key)
	}
}

func TestTableMetadataBadJSONIsReportedPerRow(t *testing.T) {
	for _, col := range []string{"COLUMNS_JSON", "INDEXES_JSON", "FOREIGN_KEYS_JSON", "PARTITIONS_JSON"} {
		t.Run(col, func(t *testing.T) {
			rows := []metricRow{tableMetadataRow(map[string]string{col: "{not json"}), tableMetadataRow(map[string]string{"TABLE_NAME": "OK"})}
			s := newSingleDatabaseScraper(t, rows)

			logs, err := s.scrapeLogs(t.Context())
			require.Error(t, err)
			assert.Contains(t, err.Error(), col)
			assert.Len(t, allRecords(logs), 1)
		})
	}
}

// A scan failure surfaces as the error of the row iteration, which the scripted client mimics.
func TestTableMetadataIterationErrorIsPartial(t *testing.T) {
	p := newScriptedProvider().
		on(containerListSQL, containerRows("3", "PDB_A", "4", "PDB_B"), nil).
		on(cdbTableQuerySQL(3), nil, io.ErrUnexpectedEOF).
		on(cdbTableQuerySQL(4), []metricRow{tableMetadataRow(map[string]string{"DB_NAMESPACE": "PDB_B"})}, nil)
	s, _ := newMetadataScraper(t, p, newFakeClock(), inCDBRoot())

	logs, err := scrapeTables(t, s)
	require.ErrorContains(t, err, io.ErrUnexpectedEOF.Error())
	assert.True(t, scrapererror.IsPartialScrapeError(err))
	assert.Contains(t, err.Error(), `"PDB_A"`)
	assert.Equal(t, []string{"PDB_B"}, recordNamespaces(logs))
}

func TestTableMetadataQueryErrorOneContainerOthersEmit(t *testing.T) {
	boom := errors.New("boom")
	p := newScriptedProvider().
		on(containerListSQL, containerRows("3", "PDB_A", "4", "PDB_B"), nil).
		on(cdbTableQuerySQL(3), nil, boom).
		on(cdbTableQuerySQL(4), []metricRow{tableMetadataRow(map[string]string{"DB_NAMESPACE": "PDB_B"})}, nil)
	s, _ := newMetadataScraper(t, p, newFakeClock(), inCDBRoot())

	logs, err := scrapeTables(t, s)
	require.ErrorContains(t, err, boom.Error())
	assert.True(t, scrapererror.IsPartialScrapeError(err))
	assert.Contains(t, err.Error(), `table metadata for container "PDB_A"`)
	assert.Equal(t, []string{"PDB_B"}, recordNamespaces(logs))
}

func TestTableMetadataMissingGrantNamesView(t *testing.T) {
	p := newScriptedProvider().
		on(containerListSQL, containerRows("3", "PDB_A"), nil).
		on(cdbTableQuerySQL(3), nil, errors.New("ORA-00942: table or view does not exist")).
		on("SELECT 1 FROM CDB_PART_TABLES WHERE ROWNUM = 1", nil, errors.New("ORA-00942: table or view does not exist"))
	s, _ := newMetadataScraper(t, p, newFakeClock(), inCDBRoot())

	_, err := scrapeTables(t, s)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "CDB_PART_TABLES")
	assert.Contains(t, err.Error(), "README")
}

func TestTableMetadataMissingGrantWithAllViewsGrantedKeepsOriginalError(t *testing.T) {
	p := newScriptedProvider().
		on(containerListSQL, containerRows("3", "PDB_A"), nil).
		on(cdbTableQuerySQL(3), nil, errors.New("ORA-00942: table or view does not exist"))
	s, _ := newMetadataScraper(t, p, newFakeClock(), inCDBRoot())

	_, err := scrapeTables(t, s)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "ORA-00942")
	assert.NotContains(t, err.Error(), "missing SELECT")
}

func TestTableMetadataCancelStopsBeforeNextContainer(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	p := newScriptedProvider().
		on(containerListSQL, containerRows("3", "PDB_A", "4", "PDB_B"), nil).
		onFunc(cdbTableQuerySQL(3), func(context.Context, ...any) ([]metricRow, error) {
			cancel()
			return []metricRow{tableMetadataRow(nil)}, nil
		}).
		on(cdbTableQuerySQL(4), []metricRow{tableMetadataRow(nil)}, nil)
	s, _ := newMetadataScraper(t, p, newFakeClock(), inCDBRoot())
	s.logsBuilderConfig.Events.DbServerViewMetadata.Enabled = false

	logs, err := s.scrapeLogs(ctx)
	require.ErrorContains(t, err, context.Canceled.Error())
	assert.Contains(t, err.Error(), `"PDB_B"`)
	assert.Empty(t, p.callsMatching(cdbTableQuerySQL(4)))
	assert.Len(t, allRecords(logs), 1)
	assert.Equal(t, []string{"PDB_B"}, s.tableGate.pendingNames())
}

func TestTableMetadataQueryTimeoutAppliesPerQuery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newScriptedProvider().
			on(containerListSQL, containerRows("3", "PDB_A", "4", "PDB_B"), nil).
			onFunc(cdbTableQuerySQL(3), func(ctx context.Context, _ ...any) ([]metricRow, error) {
				<-ctx.Done()
				return nil, ctx.Err()
			}).
			on(cdbTableQuerySQL(4), []metricRow{tableMetadataRow(map[string]string{"DB_NAMESPACE": "PDB_B"})}, nil)
		s, _ := newMetadataScraper(t, p, newFakeClock(), inCDBRoot())
		s.tableMetadataCfg.QueryTimeout = 30 * time.Second

		logs, err := scrapeTables(t, s)
		require.ErrorContains(t, err, context.DeadlineExceeded.Error())
		assert.Contains(t, err.Error(), `"PDB_A"`)
		assert.Equal(t, []string{"PDB_B"}, recordNamespaces(logs))
	})
}

func TestTableMetadataAsksForCapPlusOne(t *testing.T) {
	p := newScriptedProvider().
		on(containerListSQL, containerRows("3", "PDB_A", "4", "PDB_B"), nil).
		on(cdbTableQuerySQL(3), nil, nil).
		on(cdbTableQuerySQL(4), nil, nil)
	s, _ := newMetadataScraper(t, p, newFakeClock(), inCDBRoot())

	_, err := scrapeTables(t, s)
	require.NoError(t, err)
	for _, id := range []int{3, 4} {
		calls := p.callsMatching(cdbTableQuerySQL(id))
		require.Len(t, calls, 1)
		assert.Equal(t, []any{int64(301)}, calls[0].args)
	}
}

func TestTableMetadataCapHitDropsExtraRowAndWarns(t *testing.T) {
	p := newScriptedProvider().
		on(containerListSQL, containerRows("3", "PDB_A"), nil).
		on(cdbTableQuerySQL(3), manyTableRows(301, "PDB_A"), nil)
	s, observed := newMetadataScraper(t, p, newFakeClock(), inCDBRoot())

	logs, err := scrapeTables(t, s)
	require.NoError(t, err)
	assert.Len(t, allRecords(logs), 300)
	warns := warnings(observed)
	require.Len(t, warns, 1)
	assert.Equal(t, "PDB_A", warns[0].ContextMap()["container"])
	assert.EqualValues(t, 300, warns[0].ContextMap()["cap"])
}

func TestTableMetadataExactlyCapRowsDoesNotWarn(t *testing.T) {
	p := newScriptedProvider().
		on(containerListSQL, containerRows("3", "PDB_A"), nil).
		on(cdbTableQuerySQL(3), manyTableRows(300, "PDB_A"), nil)
	s, observed := newMetadataScraper(t, p, newFakeClock(), inCDBRoot())

	logs, err := scrapeTables(t, s)
	require.NoError(t, err)
	assert.Len(t, allRecords(logs), 300)
	assert.Empty(t, warnings(observed))
}

func TestTableMetadataCapIsPerContainer(t *testing.T) {
	p := newScriptedProvider().
		on(containerListSQL, containerRows("3", "PDB_A", "4", "PDB_B"), nil).
		on(cdbTableQuerySQL(3), manyTableRows(301, "PDB_A"), nil).
		on(cdbTableQuerySQL(4), manyTableRows(12, "PDB_B"), nil)
	s, observed := newMetadataScraper(t, p, newFakeClock(), inCDBRoot())

	logs, err := scrapeTables(t, s)
	require.NoError(t, err)
	counts := map[string]int{}
	for _, ns := range recordNamespaces(logs) {
		counts[ns]++
	}
	assert.Equal(t, map[string]int{"PDB_A": 300, "PDB_B": 12}, counts)
	require.Len(t, warnings(observed), 1)
	assert.Len(t, p.callsMatching(cdbTableQuerySQL(3)), 1)
	assert.Len(t, p.callsMatching(cdbTableQuerySQL(4)), 1)
}

func TestTableMetadataVersionGate(t *testing.T) {
	tests := []struct {
		version string
		runs    bool
	}{
		{version: "11.2.0.4.0"},
		{version: "18.0.0.0.0"},
		{version: "19.0.0.0.0", runs: true},
		{version: "", runs: true},
	}
	for _, tc := range tests {
		t.Run("version "+tc.version, func(t *testing.T) {
			p := newScriptedProvider().on(dbaTableQuerySQL, []metricRow{tableMetadataRow(nil)}, nil)
			s, observed := newMetadataScraper(t, p, newFakeClock())
			s.instanceInfo.dbVersion = tc.version

			logs, err := scrapeTables(t, s)
			require.NoError(t, err)
			if tc.runs {
				assert.Len(t, allRecords(logs), 1)
				assert.Empty(t, warnings(observed))
				return
			}
			assert.Empty(t, p.calls())
			assert.Empty(t, allRecords(logs))
			warns := warnings(observed)
			require.Len(t, warns, 1)
			assert.Equal(t, int64(19), warns[0].ContextMap()["minimum_major_version"])
		})
	}
}

func TestTableMetadataSingleDatabaseUsesOneQuery(t *testing.T) {
	p := newScriptedProvider().on(dbaTableQuerySQL, []metricRow{tableMetadataRow(map[string]string{"DB_NAMESPACE": "FREEPDB1"})}, nil)
	s, _ := newMetadataScraper(t, p, newFakeClock())
	s.instanceInfo = oracleInstanceInfo{isCDB: true, connectedToPDB: true, pdbName: "FREEPDB1"}

	logs, err := scrapeTables(t, s)
	require.NoError(t, err)
	require.Len(t, p.calls(), 1)
	assert.Empty(t, p.callsMatching(containerListSQL))
	assert.Equal(t, []string{"FREEPDB1"}, recordNamespaces(logs))
}

func TestTableMetadataClampsHugeCap(t *testing.T) {
	p := newScriptedProvider().on(dbaTableQuerySQL, nil, nil)
	s, _ := newMetadataScraper(t, p, newFakeClock())
	s.tableMetadataCfg.MaxTables = math.MaxUint32

	_, err := scrapeTables(t, s)
	require.NoError(t, err)
	calls := p.callsMatching(dbaTableQuerySQL)
	require.Len(t, calls, 1)
	assert.Equal(t, []any{int64(math.MaxInt32) + 1}, calls[0].args)
}

func TestTableMetadataListingFailureIsPartialError(t *testing.T) {
	p := newScriptedProvider().on(containerListSQL, nil, errors.New("boom"))
	s, _ := newMetadataScraper(t, p, newFakeClock(), inCDBRoot())

	_, err := scrapeTables(t, s)
	require.Error(t, err)
	assert.True(t, scrapererror.IsPartialScrapeError(err))
	assert.Contains(t, err.Error(), "container list")
}

func TestTrimToCap(t *testing.T) {
	rows := []metricRow{{"a": "1"}, {"a": "2"}, {"a": "3"}}
	got, truncated := trimToCap(rows, 2)
	assert.True(t, truncated)
	assert.Len(t, got, 2)
	got, truncated = trimToCap(rows, 3)
	assert.False(t, truncated)
	assert.Len(t, got, 3)
}

func TestBuildTableMetadataSQL(t *testing.T) {
	tests := []struct {
		name     string
		useCDB   bool
		wantView string
	}{
		{name: "CDB root uses CDB_TABLES", useCDB: true, wantView: "CDB_TABLES"},
		{name: "non-root uses DBA_TABLES", useCDB: false, wantView: "DBA_TABLES"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			scrpr := oracleScraper{useCDBTableMetadataViews: test.useCDB}
			got := scrpr.buildTableMetadataSQL()
			assert.Contains(t, got, test.wantView)
		})
	}
}
