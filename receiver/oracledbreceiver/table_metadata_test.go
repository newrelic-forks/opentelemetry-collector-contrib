// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package oracledbreceiver

import (
	"database/sql"
	"maps"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/receiver/receivertest"
	"go.uber.org/zap"

	"github.com/open-telemetry/opentelemetry-collector-contrib/receiver/oracledbreceiver/internal/metadata"
)

func newTableMetadataScraper(t *testing.T, dbclientFn clientProviderFunc) *oracleScraper {
	t.Helper()

	logsCfg := metadata.DefaultLogsBuilderConfig()
	logsCfg.Events.DbServerTableMetadata.Enabled = true
	logsCfg.Events.DbServerViewMetadata.Enabled = true

	serverAddress, serverPort, serviceInstanceID := resolveInstanceIdentity("oraclehost:1521", "oraclehost:1521/ORCL", zap.NewNop())

	return &oracleScraper{
		logger: zap.NewNop(),
		lb:     metadata.NewLogsBuilder(logsCfg, receivertest.NewNopSettings(metadata.Type)),
		dbProviderFunc: func() (*sql.DB, error) {
			return nil, nil
		},
		clientProviderFunc: dbclientFn,
		id:                 component.ID{},
		logsBuilderConfig:  logsCfg,
		tableMetadataCfg:   TableMetadataCollection{MaxTables: 300, CollectionInterval: 600 * time.Second},
		viewMetadataCfg:    ViewMetadataCollection{MaxViews: 1000, CollectionInterval: 600 * time.Second},
		instanceName:       "oraclehost:1521/ORCL",
		hostName:           "oraclehost:1521",
		obfuscator:         newObfuscator(),
		serviceInstanceID:  serviceInstanceID,
		serverAddress:      serverAddress,
		serverPort:         serverPort,
	}
}

func staticRowsFn(rows []metricRow) clientProviderFunc {
	return func(*sql.DB, string, *zap.Logger) dbClient {
		return &fakeDbClient{Responses: [][]metricRow{rows}}
	}
}

func tableMetadataRow(overrides map[string]string) metricRow {
	row := metricRow{
		"SCHEMA_NAME":  "TESTAPP",
		"TABLE_NAME":   "ORDERS",
		"DB_NAMESPACE": "ORCLPDB1",
		"ROW_COUNT":    "417628",
		"COLUMNS_JSON": `[{"name":"ID","data_type":"NUMBER","data_length":22,"nullable":"N"},` +
			`{"name":"USER_ID","data_type":"NUMBER","data_length":22,"nullable":"N"}]`,
		"INDEXES_JSON": `[{"name":"SYS_C008748","index_type":"NORMAL","uniqueness":"UNIQUE","column_names":"ID"}]`,
		"FOREIGN_KEYS_JSON": `[{"name":"SYS_C008749","column_names":"USER_ID","referenced_schema":"TESTAPP",` +
			`"referenced_table_name":"USERS","referenced_column_names":"ID","delete_rule":"NO ACTION"}]`,
		"TABLE_BYTES":          "24117248",
		"INDEX_BYTES":          "58700000",
		"LOB_BYTES":            "0",
		"TOTAL_BYTES":          "82817248",
		"PARTITIONS_JSON":      "[]",
		"IS_MATERIALIZED_VIEW": "N",
	}
	maps.Copy(row, overrides)
	return row
}

func TestScrapeTableMetadata(t *testing.T) {
	rows := []metricRow{tableMetadataRow(nil)}
	s := newTableMetadataScraper(t, staticRowsFn(rows))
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

	size, ok := record.Attributes().Get("oracledb.table.size")
	require.True(t, ok)
	require.Equal(t, 4, size.Slice().Len())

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
	s := newTableMetadataScraper(t, staticRowsFn(rows))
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
	s := newTableMetadataScraper(t, staticRowsFn(rows))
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
	s := newTableMetadataScraper(t, staticRowsFn(rows))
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

func TestScrapeTableMetadataRespectsCollectionInterval(t *testing.T) {
	rows := []metricRow{tableMetadataRow(nil)}
	s := newTableMetadataScraper(t, staticRowsFn(rows))
	s.tableMetadataCfg.CollectionInterval = time.Minute
	s.lastTableMetadataTimestamp = time.Now()
	// View metadata would otherwise run on the same scrapeLogs call; disable it for
	// this test so only the table-metadata skip behavior is under test.
	s.logsBuilderConfig.Events.DbServerViewMetadata.Enabled = false

	logs, err := s.scrapeLogs(t.Context())
	require.NoError(t, err)
	assert.Equal(t, 0, logs.ResourceLogs().Len(), "scrape within the collection interval should be skipped")
}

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

func TestScrapeViewMetadata(t *testing.T) {
	rows := []metricRow{tableViewMetadataRow(nil)}
	s := newTableMetadataScraper(t, staticRowsFn(rows))
	s.logsBuilderConfig.Events.DbServerTableMetadata.Enabled = false

	logs, err := s.scrapeLogs(t.Context())
	require.NoError(t, err)

	require.Equal(t, 1, logs.ResourceLogs().Len())
	records := logs.ResourceLogs().At(0).ScopeLogs().At(0).LogRecords()
	require.Equal(t, 1, records.Len())
	record := records.At(0)
	assert.Equal(t, "db.server.view_metadata", record.EventName())

	definition, ok := record.Attributes().Get("oracledb.view.definition")
	require.True(t, ok)
	assert.Equal(t, "SELECT user_id FROM orders", definition.Str())

	columns, ok := record.Attributes().Get("oracledb.table.columns")
	require.True(t, ok)
	assert.Equal(t, 1, columns.Slice().Len())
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
