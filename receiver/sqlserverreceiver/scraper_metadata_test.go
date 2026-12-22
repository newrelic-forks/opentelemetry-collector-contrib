// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package sqlserverreceiver

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	mssql "github.com/microsoft/go-mssqldb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/receiver/receivertest"
	"go.opentelemetry.io/collector/scraper/scrapererror"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/open-telemetry/opentelemetry-collector-contrib/internal/sqlquery"
	"github.com/open-telemetry/opentelemetry-collector-contrib/pkg/golden"
	"github.com/open-telemetry/opentelemetry-collector-contrib/pkg/pdatatest/plogtest"
	"github.com/open-telemetry/opentelemetry-collector-contrib/receiver/sqlserverreceiver/internal/metadata"
)

var metadataFixedNow = time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)

const metadataRetryGap = time.Minute

var useDatabasePrefix = regexp.MustCompile(`^USE \[((?:[^\]]|\]\])+)\];`)

// metadataFake stands in for the database in the metadata tests. It answers the target
// listing, the per-database query and the permission probe, records what was asked, and
// models the session state (current database, lock timeout) the receiver must restore.
type metadataFake struct {
	targets  []sqlquery.StringMap
	listErr  error
	rows     map[string][]sqlquery.StringMap
	errs     map[string]error
	probe    map[string]string
	probeErr map[string]error
	// setupErr and restoreErr fail the statements that switch to and from a database.
	setupErr   map[string]error
	restoreErr error
	openErr    error
	// onQuery runs before each per-database query, with the database name.
	onQuery func(ctx context.Context, database string)

	originalDB  string
	currentDB   string
	lockTimeout int

	listCalls  int
	queried    []string
	limitArgs  map[string]any
	deadlines  map[string]time.Time
	nullWarnDB map[string]bool
	// events is the ordered log of connection events and statements.
	events []string
}

func newMetadataFake(targets ...sqlquery.StringMap) *metadataFake {
	return &metadataFake{
		targets:     targets,
		rows:        map[string][]sqlquery.StringMap{},
		errs:        map[string]error{},
		probe:       map[string]string{},
		probeErr:    map[string]error{},
		setupErr:    map[string]error{},
		limitArgs:   map[string]any{},
		deadlines:   map[string]time.Time{},
		nullWarnDB:  map[string]bool{},
		originalDB:  "master",
		currentDB:   "master",
		lockTimeout: -1,
	}
}

func metadataTargetRow(name string, compat, major, edition int) sqlquery.StringMap {
	return sqlquery.StringMap{
		"database_name":       name,
		"compatibility_level": fmt.Sprint(compat),
		"major_version":       fmt.Sprint(major),
		"engine_edition":      fmt.Sprint(edition),
	}
}

func healthyTarget(name string) sqlquery.StringMap {
	return metadataTargetRow(name, 150, 15, 2)
}

func databaseOf(query string) string {
	m := useDatabasePrefix.FindStringSubmatch(query)
	if m == nil {
		return ""
	}
	return strings.ReplaceAll(m[1], "]]", "]")
}

var lockTimeoutStatement = regexp.MustCompile(`SET LOCK_TIMEOUT (-?\d+);$`)

// install makes the scraper use the fake for queries and for pinned connections.
func (f *metadataFake) install(scraper *sqlServerScraperHelper) {
	scraper.clientProviderFunc = f.provider(scraper.sqlQuery)
	scraper.openSession = func(context.Context) (metadataSession, error) {
		if f.openErr != nil {
			return metadataSession{}, f.openErr
		}
		f.events = append(f.events, "OPEN")
		return metadataSession{db: sqlquery.DbWrapper{}, release: func(discard bool) {
			f.events = append(f.events, fmt.Sprintf("RELEASE discard=%t", discard))
		}}, nil
	}
}

func (f *metadataFake) provider(mainQuery string) sqlquery.ClientProviderFunc {
	return func(_ sqlquery.Db, query string, _ *zap.Logger, _ sqlquery.TelemetryConfig) sqlquery.DbClient {
		return queryRowsFuncClient{queryRowsFunc: func(ctx context.Context, args ...any) ([]sqlquery.StringMap, error) {
			switch {
			case strings.Contains(query, "compatibility_level"):
				f.listCalls++
				return f.targets, f.listErr
			case query == currentDatabaseQuery:
				f.events = append(f.events, query)
				return []sqlquery.StringMap{{"database_name": f.originalDB}}, nil
			case strings.HasPrefix(query, "USE [") || strings.HasPrefix(query, "SET LOCK_TIMEOUT"):
				f.events = append(f.events, query)
				db := databaseOf(query)
				if m := lockTimeoutStatement.FindStringSubmatch(query); m != nil {
					f.lockTimeout, _ = strconv.Atoi(m[1])
				}
				if db != "" {
					if db == f.originalDB && f.lockTimeout == -1 {
						if f.restoreErr != nil {
							return nil, f.restoreErr
						}
					} else if err := f.setupErr[db]; err != nil {
						return nil, err
					}
					f.currentDB = db
				}
				return nil, nil
			case strings.Contains(query, "has_view_definition"):
				f.events = append(f.events, "probe "+f.currentDB)
				if err := f.probeErr[f.currentDB]; err != nil {
					return nil, err
				}
				if v, ok := f.probe[f.currentDB]; ok {
					return []sqlquery.StringMap{{"has_view_definition": v}}, nil
				}
				return nil, nil
			case query == mainQuery:
				db := f.currentDB
				f.events = append(f.events, "query "+db)
				f.queried = append(f.queried, db)
				if deadline, ok := ctx.Deadline(); ok {
					f.deadlines[db] = deadline
				}
				for _, arg := range args {
					if named, ok := arg.(sql.NamedArg); ok {
						f.limitArgs[db] = named.Value
					}
				}
				if f.onQuery != nil {
					f.onQuery(ctx, db)
				}
				if err := f.errs[db]; err != nil {
					return nil, err
				}
				if f.nullWarnDB[db] {
					return f.rows[db], sqlquery.ErrNullValueWarning
				}
				return f.rows[db], nil
			}
			return nil, fmt.Errorf("unexpected query: %s", query)
		}}
	}
}

const metadataColumnsJSON = `[{"name":"id","data_type":"int","max_length":4,"precision":10,"scale":0,"nullable":false}]`

func tableRows(db string, n int) []sqlquery.StringMap {
	rows := make([]sqlquery.StringMap, 0, n)
	for i := range n {
		rows = append(rows, sqlquery.StringMap{
			"database_name":   db,
			"schema_name":     "dbo",
			"owner_name":      "dbo",
			"table_id":        fmt.Sprint(1000 + i),
			"table_name":      fmt.Sprintf("t%03d", i),
			"partition_count": "1",
			"columns_json":    metadataColumnsJSON,
			"computer_name":   "host",
			"sql_instance":    "inst",
		})
	}
	return rows
}

func viewRows(db string, n int) []sqlquery.StringMap {
	rows := make([]sqlquery.StringMap, 0, n)
	for i := range n {
		rows = append(rows, sqlquery.StringMap{
			"database_name": db,
			"schema_name":   "dbo",
			"view_id":       fmt.Sprint(2000 + i),
			"view_name":     fmt.Sprintf("v%03d", i),
			"create_date":   "2026-01-01T03:04:05.0000000+00:00",
			"modify_date":   "2026-01-02T03:04:05.0000000+00:00",
			"definition":    "CREATE VIEW v AS SELECT 1",
			"columns_json":  metadataColumnsJSON,
			"computer_name": "host",
			"sql_instance":  "inst",
		})
	}
	return rows
}

func newMetadataLogger() (*zap.Logger, *observer.ObservedLogs) {
	core, logs := observer.New(zapcore.WarnLevel)
	return zap.New(core), logs
}

func newTableMetadataScraper(t *testing.T) *sqlServerScraperHelper {
	t.Helper()
	return newMetadataScraperFor(t, true)
}

func newViewMetadataScraper(t *testing.T) *sqlServerScraperHelper {
	t.Helper()
	return newMetadataScraperFor(t, false)
}

func newMetadataScraperFor(t *testing.T, table bool) *sqlServerScraperHelper {
	t.Helper()

	cfg := createDefaultConfig().(*Config)
	cfg.Username = "sa"
	cfg.Password = "password"
	cfg.Port = 1433
	cfg.Server = "0.0.0.0"
	enableSQLServerResourceAttributesForTests(&cfg.LogsBuilderConfig.ResourceAttributes)
	configureAllScraperMetricsAndEvents(cfg, false)
	cfg.LogsBuilderConfig.Events.DbServerTableMetadata.Enabled = table
	cfg.LogsBuilderConfig.Events.DbServerViewMetadata.Enabled = !table
	require.NoError(t, cfg.Validate())

	scrapers, _ := setupSQLServerLogsScrapers(receivertest.NewNopSettings(metadata.Type), cfg)
	require.NotEmpty(t, scrapers)

	scraper := scrapers[0]
	scraper.db = &sql.DB{}
	scraper.now = func() time.Time { return metadataFixedNow }
	return scraper
}

// fixtureFake serves the checked-in fixture rows for one healthy database.
func fixtureFake(t *testing.T, scraper *sqlServerScraperHelper, fixture string) {
	t.Helper()
	rows, err := readFile(fixture)
	require.NoError(t, err)
	fake := newMetadataFake(healthyTarget("AdventureWorks"))
	fake.rows["AdventureWorks"] = rows
	fake.install(scraper)
}

func databasesOf(logs plog.Logs) map[string]int {
	counts := map[string]int{}
	for _, rl := range logs.ResourceLogs().All() {
		for _, sl := range rl.ScopeLogs().All() {
			for _, record := range sl.LogRecords().All() {
				ns, _ := record.Attributes().Get("db.namespace")
				counts[ns.Str()]++
			}
		}
	}
	return counts
}

func warnsWithMessage(logs *observer.ObservedLogs, message string) []observer.LoggedEntry {
	return logs.FilterMessage(message).All()
}

func TestTableMetadataQuery(t *testing.T) {
	scraper := newTableMetadataScraper(t)
	fixtureFake(t, scraper, "tableMetadataQueryData.txt")

	actualLogs, err := scraper.ScrapeLogs(t.Context())
	require.NoError(t, err)

	expectedFile := filepath.Join("testdata", "expectedTableMetadataQuery.yaml")
	// Uncomment line below to re-generate expected logs.
	// golden.WriteLogs(t, expectedFile, actualLogs)
	expectedLogs, err := golden.ReadLogs(expectedFile)
	require.NoError(t, err)
	require.NoError(t, plogtest.CompareLogs(expectedLogs, actualLogs, plogtest.IgnoreTimestamp()))

	records := actualLogs.ResourceLogs().At(0).ScopeLogs().At(0).LogRecords()
	assert.Equal(t, "db.server.table_metadata", records.At(0).EventName())
	assert.Equal(t, metadataFixedNow, records.At(0).Timestamp().AsTime().UTC())

	owner, ok := records.At(0).Attributes().Get("sqlserver.schema.owner")
	require.True(t, ok)
	assert.Equal(t, "db_owner_role", owner.Str())
}

// A table with no indexes or foreign keys has those sub-selects come back as SQL NULL
// (absent from the row map), which must be reported as an empty list, not a parse error.
func TestTableMetadataHandlesMissingNestedData(t *testing.T) {
	scraper := newTableMetadataScraper(t)
	fixtureFake(t, scraper, "tableMetadataQueryData.txt")

	actualLogs, err := scraper.ScrapeLogs(t.Context())
	require.NoError(t, err)

	records := actualLogs.ResourceLogs().At(0).ScopeLogs().At(0).LogRecords()
	for i := range records.Len() {
		record := records.At(i)
		name, ok := record.Attributes().Get("sqlserver.object.name")
		require.True(t, ok)
		if name.Str() != "Customers" {
			continue
		}

		indexes, ok := record.Attributes().Get("sqlserver.table.indexes")
		require.True(t, ok)
		assert.Equal(t, 0, indexes.Slice().Len())

		foreignKeys, ok := record.Attributes().Get("sqlserver.table.foreign_keys")
		require.True(t, ok)
		assert.Equal(t, 0, foreignKeys.Slice().Len())
		return
	}
	t.Fatal("expected a Customers row in the fixture")
}

func TestTableMetadataEmptyDatabase(t *testing.T) {
	scraper := newTableMetadataScraper(t)
	logger, logs := newMetadataLogger()
	scraper.logger = logger
	fake := newMetadataFake(healthyTarget("a"))
	fake.probe["a"] = "1"
	fake.install(scraper)

	actual, err := scraper.ScrapeLogs(t.Context())
	require.NoError(t, err)
	assert.Equal(t, 0, actual.LogRecordCount())
	assert.Equal(t, 0, logs.Len())
}

func TestTableMetadataEmptyDatabaseWarnsWithoutViewDefinition(t *testing.T) {
	scraper := newTableMetadataScraper(t)
	logger, logs := newMetadataLogger()
	scraper.logger = logger
	fake := newMetadataFake(healthyTarget("a"))
	fake.probe["a"] = "0"
	fake.install(scraper)

	actual, err := scraper.ScrapeLogs(t.Context())
	require.NoError(t, err)
	assert.Equal(t, 0, actual.LogRecordCount())
	require.Equal(t, 1, logs.Len())
	entry := logs.All()[0]
	assert.Equal(t, zapcore.WarnLevel, entry.Level)
	assert.Contains(t, entry.Message, "VIEW DEFINITION")
	assert.Equal(t, "a", entry.ContextMap()["database"])
}

func TestTableMetadataEmptyDatabaseProbeErrorIsReported(t *testing.T) {
	scraper := newTableMetadataScraper(t)
	fake := newMetadataFake(healthyTarget("a"))
	fake.probeErr["a"] = errors.New("probe failed")
	fake.install(scraper)

	_, err := scraper.ScrapeLogs(t.Context())
	require.Error(t, err)
	assert.True(t, scrapererror.IsPartialScrapeError(err))
	assert.Contains(t, err.Error(), `database "a"`)
}

func TestTableMetadataNullWarningKeepsRows(t *testing.T) {
	scraper := newTableMetadataScraper(t)
	fake := newMetadataFake(healthyTarget("a"))
	fake.rows["a"] = tableRows("a", 2)
	fake.nullWarnDB["a"] = true
	fake.install(scraper)

	actual, err := scraper.ScrapeLogs(t.Context())
	require.NoError(t, err)
	assert.Equal(t, 2, actual.LogRecordCount())
}

func TestTableMetadataMissingPartitionCountIsParseError(t *testing.T) {
	scraper := newTableMetadataScraper(t)
	fake := newMetadataFake(healthyTarget("a"))
	rows := tableRows("a", 2)
	delete(rows[0], "partition_count")
	fake.rows["a"] = rows
	fake.install(scraper)

	actual, err := scraper.ScrapeLogs(t.Context())
	require.Error(t, err)
	assert.True(t, scrapererror.IsPartialScrapeError(err))
	assert.Contains(t, err.Error(), "a.dbo.t000")
	assert.Equal(t, 1, actual.LogRecordCount())
}

func TestTableMetadataEventHasNoSizeOrRowCountAttributes(t *testing.T) {
	scraper := newTableMetadataScraper(t)
	fake := newMetadataFake(healthyTarget("a"))
	fake.rows["a"] = tableRows("a", 1)
	fake.install(scraper)

	actual, err := scraper.ScrapeLogs(t.Context())
	require.NoError(t, err)
	require.Equal(t, 1, actual.LogRecordCount())
	attrs := actual.ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0).Attributes()
	for _, key := range []string{"sqlserver.table.row_count", "sqlserver.table.size.data", "sqlserver.table.size.total", "sqlserver.table.size.used"} {
		_, ok := attrs.Get(key)
		assert.False(t, ok, key)
	}
	partitions, ok := attrs.Get("sqlserver.table.partition_count")
	require.True(t, ok)
	assert.Equal(t, int64(1), partitions.Int())
}

func TestTableMetadataParseErrorNamesDatabaseAndTable(t *testing.T) {
	scraper := newTableMetadataScraper(t)
	fake := newMetadataFake(healthyTarget("a"))
	rows := tableRows("a", 3)
	rows[1]["table_id"] = "not-a-number"
	rows[2]["columns_json"] = "{not json"
	fake.rows["a"] = rows
	fake.install(scraper)

	actual, err := scraper.ScrapeLogs(t.Context())
	require.Error(t, err)
	assert.True(t, scrapererror.IsPartialScrapeError(err))
	assert.Contains(t, err.Error(), "a.dbo.t001")
	assert.Contains(t, err.Error(), "a.dbo.t002")
	assert.Equal(t, 1, actual.LogRecordCount())
}

func TestTableMetadataScanErrorIsPartialAndNamesDatabase(t *testing.T) {
	scraper := newTableMetadataScraper(t)
	fake := newMetadataFake(healthyTarget("a"), healthyTarget("b"))
	fake.errs["a"] = errors.New("sql: Scan error on column index 3")
	fake.rows["b"] = tableRows("b", 2)
	fake.install(scraper)

	actual, err := scraper.ScrapeLogs(t.Context())
	require.Error(t, err)
	assert.True(t, scrapererror.IsPartialScrapeError(err))
	assert.Contains(t, err.Error(), `database "a"`)
	assert.Contains(t, err.Error(), "Scan error")
	assert.Equal(t, map[string]int{"b": 2}, databasesOf(actual))
}

func TestTableMetadataQueryErrorIsPartialAndNamesDatabase(t *testing.T) {
	scraper := newTableMetadataScraper(t)
	fake := newMetadataFake(healthyTarget("a"), healthyTarget("b"))
	fake.rows["a"] = tableRows("a", 1)
	fake.errs["b"] = errors.New("boom")
	fake.install(scraper)

	actual, err := scraper.ScrapeLogs(t.Context())
	require.Error(t, err)
	assert.True(t, scrapererror.IsPartialScrapeError(err))
	assert.Contains(t, err.Error(), `database "b"`)
	assert.Equal(t, map[string]int{"a": 1}, databasesOf(actual))
}

func TestTableMetadataPermissionDeniedMentionsGrant(t *testing.T) {
	scraper := newTableMetadataScraper(t)
	fake := newMetadataFake(healthyTarget("a"))
	fake.errs["a"] = mssql.Error{Number: 916, Message: "The server principal is not able to access the database"}
	fake.install(scraper)

	_, err := scraper.ScrapeLogs(t.Context())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "CONNECT ANY DATABASE")
	assert.Contains(t, err.Error(), `database "a"`)
}

func TestTableMetadataListingErrorIsReturned(t *testing.T) {
	scraper := newTableMetadataScraper(t)
	fake := newMetadataFake()
	fake.listErr = errors.New("cannot list")
	fake.install(scraper)

	actual, err := scraper.ScrapeLogs(t.Context())
	require.Error(t, err)
	assert.False(t, scrapererror.IsPartialScrapeError(err))
	assert.Contains(t, err.Error(), "cannot list")
	assert.Equal(t, 0, actual.LogRecordCount())
}

func TestTableMetadataCancelledContextStops(t *testing.T) {
	scraper := newTableMetadataScraper(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	fake := newMetadataFake(healthyTarget("a"), healthyTarget("b"))
	fake.rows["a"] = tableRows("a", 2)
	fake.rows["b"] = tableRows("b", 2)
	fake.onQuery = func(_ context.Context, _ string) { cancel() }
	fake.install(scraper)

	actual, err := scraper.ScrapeLogs(ctx)
	require.Error(t, err)
	assert.ErrorContains(t, err, context.Canceled.Error())
	assert.Equal(t, []string{"a"}, fake.queried)
	assert.Empty(t, databasesOf(actual), "rows read after the context ended may be partial")
}

func TestTableMetadataCapHitDropsExtraRowAndWarnsOnce(t *testing.T) {
	scraper := newTableMetadataScraper(t)
	logger, logs := newMetadataLogger()
	scraper.logger = logger
	scraper.config.TableMetadataCollection.MaxTables = 2
	fake := newMetadataFake(healthyTarget("a"))
	fake.rows["a"] = tableRows("a", 3)
	fake.install(scraper)

	actual, err := scraper.ScrapeLogs(t.Context())
	require.NoError(t, err)
	assert.Equal(t, 2, actual.LogRecordCount())
	warns := warnsWithMessage(logs, "table metadata truncated at the configured limit")
	require.Len(t, warns, 1)
	assert.Equal(t, "a", warns[0].ContextMap()["database"])
	assert.EqualValues(t, 2, warns[0].ContextMap()["max_tables"])
}

func TestTableMetadataCapIsPerDatabase(t *testing.T) {
	scraper := newTableMetadataScraper(t)
	logger, logs := newMetadataLogger()
	scraper.logger = logger
	scraper.config.TableMetadataCollection.MaxTables = 2
	fake := newMetadataFake(healthyTarget("a"), healthyTarget("b"))
	fake.rows["a"] = tableRows("a", 3)
	fake.rows["b"] = tableRows("b", 3)
	fake.install(scraper)

	actual, err := scraper.ScrapeLogs(t.Context())
	require.NoError(t, err)
	assert.Equal(t, map[string]int{"a": 2, "b": 2}, databasesOf(actual))
	assert.Len(t, warnsWithMessage(logs, "table metadata truncated at the configured limit"), 2)
	assert.Equal(t, map[string]any{"a": uint(2), "b": uint(2)}, fake.limitArgs)
}

func TestTableMetadataExactlyCapRowsDoesNotWarn(t *testing.T) {
	scraper := newTableMetadataScraper(t)
	logger, logs := newMetadataLogger()
	scraper.logger = logger
	scraper.config.TableMetadataCollection.MaxTables = 2
	fake := newMetadataFake(healthyTarget("a"))
	fake.rows["a"] = tableRows("a", 2)
	fake.install(scraper)

	actual, err := scraper.ScrapeLogs(t.Context())
	require.NoError(t, err)
	assert.Equal(t, 2, actual.LogRecordCount())
	assert.Equal(t, 0, logs.Len())
}

func TestTableMetadataSkipsDatabaseBelowCompatLevel(t *testing.T) {
	scraper := newTableMetadataScraper(t)
	fake := newMetadataFake(healthyTarget("A"), metadataTargetRow("B", 120, 15, 2))
	fake.rows["A"] = tableRows("A", 1)
	fake.install(scraper)

	actual, err := scraper.ScrapeLogs(t.Context())
	require.Error(t, err)
	assert.True(t, scrapererror.IsPartialScrapeError(err))
	assert.Contains(t, err.Error(), `database "B"`)
	assert.Equal(t, []string{"A"}, fake.queried)
	assert.Equal(t, map[string]int{"A": 1}, databasesOf(actual))
	assert.Contains(t, err.Error(), "120")
}

func TestTableMetadataSkipsAllBelowSQL2017(t *testing.T) {
	scraper := newTableMetadataScraper(t)
	fake := newMetadataFake(metadataTargetRow("a", 130, 13, 2), metadataTargetRow("b", 130, 13, 2))
	fake.install(scraper)

	_, err := scraper.ScrapeLogs(t.Context())
	require.Error(t, err)
	assert.Empty(t, fake.queried)
	assert.Contains(t, err.Error(), `database "a"`)
	assert.Contains(t, err.Error(), `database "b"`)
}

func TestTableMetadataPartialErrorKeepsLogs(t *testing.T) {
	scraper := newTableMetadataScraper(t)
	fake := newMetadataFake(healthyTarget("a"), healthyTarget("b"))
	fake.errs["a"] = errors.New("boom")
	fake.rows["b"] = tableRows("b", 2)
	fake.install(scraper)

	actual, err := scraper.ScrapeLogs(t.Context())
	require.Error(t, err)
	assert.True(t, scrapererror.IsPartialScrapeError(err))
	assert.Equal(t, 2, actual.LogRecordCount())
}

func TestViewMetadataQuery(t *testing.T) {
	scraper := newViewMetadataScraper(t)
	fixtureFake(t, scraper, "viewMetadataQueryData.txt")

	actualLogs, err := scraper.ScrapeLogs(t.Context())
	require.NoError(t, err)

	expectedFile := filepath.Join("testdata", "expectedViewMetadataQuery.yaml")
	// Uncomment line below to re-generate expected logs.
	// golden.WriteLogs(t, expectedFile, actualLogs)
	expectedLogs, err := golden.ReadLogs(expectedFile)
	require.NoError(t, err)
	require.NoError(t, plogtest.CompareLogs(expectedLogs, actualLogs, plogtest.IgnoreTimestamp()))

	records := actualLogs.ResourceLogs().At(0).ScopeLogs().At(0).LogRecords()
	assert.Equal(t, "db.server.view_metadata", records.At(0).EventName())

	createTime, ok := records.At(0).Attributes().Get("sqlserver.view.create_time")
	require.True(t, ok)
	assert.Equal(t, "2026-01-01T03:04:05.0000000+00:00", createTime.Str())
	modifyTime, ok := records.At(0).Attributes().Get("sqlserver.view.modify_time")
	require.True(t, ok)
	assert.Equal(t, "2026-01-02T03:04:05.0000000+00:00", modifyTime.Str())
}

func TestViewMetadataEmptyDatabase(t *testing.T) {
	scraper := newViewMetadataScraper(t)
	logger, logs := newMetadataLogger()
	scraper.logger = logger
	fake := newMetadataFake(healthyTarget("a"))
	fake.probe["a"] = "1"
	fake.install(scraper)

	actual, err := scraper.ScrapeLogs(t.Context())
	require.NoError(t, err)
	assert.Equal(t, 0, actual.LogRecordCount())
	assert.Equal(t, 0, logs.Len())
}

func TestViewMetadataEmptyDatabaseWarnsWithoutViewDefinition(t *testing.T) {
	scraper := newViewMetadataScraper(t)
	logger, logs := newMetadataLogger()
	scraper.logger = logger
	fake := newMetadataFake(healthyTarget("a"))
	fake.probe["a"] = "0"
	fake.install(scraper)

	_, err := scraper.ScrapeLogs(t.Context())
	require.NoError(t, err)
	require.Equal(t, 1, logs.Len())
	assert.Contains(t, logs.All()[0].Message, "VIEW DEFINITION")
	assert.Equal(t, "a", logs.All()[0].ContextMap()["database"])
}

func TestViewMetadataNullDefinitionAndColumns(t *testing.T) {
	scraper := newViewMetadataScraper(t)
	fake := newMetadataFake(healthyTarget("a"))
	rows := viewRows("a", 1)
	delete(rows[0], "definition")
	delete(rows[0], "columns_json")
	fake.rows["a"] = rows
	fake.install(scraper)

	actual, err := scraper.ScrapeLogs(t.Context())
	require.NoError(t, err)
	require.Equal(t, 1, actual.LogRecordCount())
	record := actual.ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0)
	definition, ok := record.Attributes().Get("sqlserver.view.definition")
	require.True(t, ok)
	assert.Empty(t, definition.Str())
	columns, ok := record.Attributes().Get("sqlserver.table.columns")
	require.True(t, ok)
	assert.Equal(t, 0, columns.Slice().Len())
}

func TestViewMetadataParseErrorNamesDatabaseAndView(t *testing.T) {
	scraper := newViewMetadataScraper(t)
	fake := newMetadataFake(healthyTarget("a"))
	rows := viewRows("a", 2)
	rows[0]["view_id"] = "x"
	fake.rows["a"] = rows
	fake.install(scraper)

	actual, err := scraper.ScrapeLogs(t.Context())
	require.Error(t, err)
	assert.True(t, scrapererror.IsPartialScrapeError(err))
	assert.Contains(t, err.Error(), "a.dbo.v000")
	assert.Equal(t, 1, actual.LogRecordCount())
}

func TestViewMetadataScanErrorIsPartialAndNamesDatabase(t *testing.T) {
	scraper := newViewMetadataScraper(t)
	fake := newMetadataFake(healthyTarget("a"), healthyTarget("b"))
	fake.errs["a"] = errors.New("sql: Scan error on column index 3")
	fake.rows["b"] = viewRows("b", 2)
	fake.install(scraper)

	actual, err := scraper.ScrapeLogs(t.Context())
	require.Error(t, err)
	assert.True(t, scrapererror.IsPartialScrapeError(err))
	assert.Contains(t, err.Error(), `database "a"`)
	assert.Equal(t, map[string]int{"b": 2}, databasesOf(actual))
}

func TestViewMetadataQueryErrorIsPartialAndNamesDatabase(t *testing.T) {
	scraper := newViewMetadataScraper(t)
	fake := newMetadataFake(healthyTarget("a"), healthyTarget("b"))
	fake.rows["a"] = viewRows("a", 1)
	fake.errs["b"] = errors.New("boom")
	fake.install(scraper)

	actual, err := scraper.ScrapeLogs(t.Context())
	require.Error(t, err)
	assert.Contains(t, err.Error(), `database "b"`)
	assert.Equal(t, map[string]int{"a": 1}, databasesOf(actual))
}

func TestViewMetadataCancelledContextStops(t *testing.T) {
	scraper := newViewMetadataScraper(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	fake := newMetadataFake(healthyTarget("a"), healthyTarget("b"))
	fake.rows["a"] = viewRows("a", 1)
	fake.onQuery = func(_ context.Context, _ string) { cancel() }
	fake.install(scraper)

	actual, err := scraper.ScrapeLogs(ctx)
	require.ErrorContains(t, err, context.Canceled.Error())
	assert.Equal(t, []string{"a"}, fake.queried)
	assert.Empty(t, databasesOf(actual), "rows read after the context ended may be partial")
}

func TestViewMetadataCapHitDropsExtraRowAndWarnsOnce(t *testing.T) {
	scraper := newViewMetadataScraper(t)
	logger, logs := newMetadataLogger()
	scraper.logger = logger
	scraper.config.ViewMetadataCollection.MaxViews = 2
	fake := newMetadataFake(healthyTarget("a"))
	fake.rows["a"] = viewRows("a", 3)
	fake.install(scraper)

	actual, err := scraper.ScrapeLogs(t.Context())
	require.NoError(t, err)
	assert.Equal(t, 2, actual.LogRecordCount())
	warns := warnsWithMessage(logs, "view metadata truncated at the configured limit")
	require.Len(t, warns, 1)
	assert.Equal(t, "a", warns[0].ContextMap()["database"])
	assert.EqualValues(t, 2, warns[0].ContextMap()["max_views"])
}

func TestViewMetadataCapIsPerDatabase(t *testing.T) {
	scraper := newViewMetadataScraper(t)
	logger, logs := newMetadataLogger()
	scraper.logger = logger
	scraper.config.ViewMetadataCollection.MaxViews = 2
	fake := newMetadataFake(healthyTarget("a"), healthyTarget("b"))
	fake.rows["a"] = viewRows("a", 3)
	fake.rows["b"] = viewRows("b", 3)
	fake.install(scraper)

	actual, err := scraper.ScrapeLogs(t.Context())
	require.NoError(t, err)
	assert.Equal(t, map[string]int{"a": 2, "b": 2}, databasesOf(actual))
	assert.Len(t, warnsWithMessage(logs, "view metadata truncated at the configured limit"), 2)
}

func TestViewMetadataSkipsDatabaseBelowCompatLevel(t *testing.T) {
	scraper := newViewMetadataScraper(t)
	fake := newMetadataFake(healthyTarget("A"), metadataTargetRow("B", 120, 15, 2))
	fake.rows["A"] = viewRows("A", 1)
	fake.install(scraper)

	actual, err := scraper.ScrapeLogs(t.Context())
	require.Error(t, err)
	assert.True(t, scrapererror.IsPartialScrapeError(err))
	assert.Contains(t, err.Error(), `database "B"`)
	assert.Equal(t, []string{"A"}, fake.queried)
	assert.Equal(t, 1, actual.LogRecordCount())
}

func TestViewMetadataLongDefinitionIsKept(t *testing.T) {
	scraper := newViewMetadataScraper(t)
	fake := newMetadataFake(healthyTarget("a"))
	rows := viewRows("a", 1)
	definition := "CREATE VIEW v AS SELECT 1 " + strings.Repeat("-- padding\n", 100_000)
	rows[0]["definition"] = definition
	fake.rows["a"] = rows
	fake.install(scraper)

	actual, err := scraper.ScrapeLogs(t.Context())
	require.NoError(t, err)
	record := actual.ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0)
	got, ok := record.Attributes().Get("sqlserver.view.definition")
	require.True(t, ok)
	assert.Equal(t, definition, got.Str())
}

func TestViewMetadataPartialErrorKeepsLogs(t *testing.T) {
	scraper := newViewMetadataScraper(t)
	fake := newMetadataFake(healthyTarget("a"), healthyTarget("b"))
	fake.errs["a"] = errors.New("boom")
	fake.rows["b"] = viewRows("b", 2)
	fake.install(scraper)

	actual, err := scraper.ScrapeLogs(t.Context())
	require.Error(t, err)
	assert.True(t, scrapererror.IsPartialScrapeError(err))
	assert.Equal(t, 2, actual.LogRecordCount())
}

func TestTableMetadataIntervalGating(t *testing.T) {
	interval := time.Minute
	run := func(t *testing.T, offset time.Duration) (ran bool) {
		t.Helper()
		scraper := newTableMetadataScraper(t)
		scraper.config.TableMetadataCollection.CollectionInterval = interval
		fake := newMetadataFake(healthyTarget("a"))
		fake.rows["a"] = tableRows("a", 1)
		fake.install(scraper)

		_, err := scraper.ScrapeLogs(t.Context())
		require.NoError(t, err)
		require.Len(t, fake.queried, 1)

		scraper.now = func() time.Time { return metadataFixedNow.Add(offset) }
		_, err = scraper.ScrapeLogs(t.Context())
		require.NoError(t, err)
		return len(fake.queried) == 2
	}

	t.Run("skipped one second before the interval", func(t *testing.T) {
		assert.False(t, run(t, interval-time.Second))
	})
	t.Run("runs exactly at the interval", func(t *testing.T) {
		assert.True(t, run(t, interval))
	})
	t.Run("runs after the interval", func(t *testing.T) {
		assert.True(t, run(t, interval+time.Second))
	})
}

func TestViewMetadataIntervalGating(t *testing.T) {
	interval := time.Minute
	scraper := newViewMetadataScraper(t)
	scraper.config.ViewMetadataCollection.CollectionInterval = interval
	fake := newMetadataFake(healthyTarget("a"))
	fake.rows["a"] = viewRows("a", 1)
	fake.install(scraper)

	_, err := scraper.ScrapeLogs(t.Context())
	require.NoError(t, err)

	scraper.now = func() time.Time { return metadataFixedNow.Add(interval - time.Second) }
	actual, err := scraper.ScrapeLogs(t.Context())
	require.NoError(t, err)
	assert.Equal(t, 0, actual.LogRecordCount())
	assert.Len(t, fake.queried, 1)

	scraper.now = func() time.Time { return metadataFixedNow.Add(interval) }
	_, err = scraper.ScrapeLogs(t.Context())
	require.NoError(t, err)
	assert.Len(t, fake.queried, 2)
}

func TestTableMetadataFirstRunIsNotSkipped(t *testing.T) {
	scraper := newTableMetadataScraper(t)
	fake := newMetadataFake(healthyTarget("a"))
	fake.rows["a"] = tableRows("a", 1)
	fake.install(scraper)

	actual, err := scraper.ScrapeLogs(t.Context())
	require.NoError(t, err)
	assert.Equal(t, 1, actual.LogRecordCount())
}

func tick(scraper *sqlServerScraperHelper, d time.Duration) {
	now := scraper.now()
	scraper.now = func() time.Time { return now.Add(d) }
}

// Only databases that failed are queried again at the next tick; what was collected is
// not emitted twice.
func TestTableMetadataRetriesOnlyFailedDatabases(t *testing.T) {
	scraper := newTableMetadataScraper(t)
	fake := newMetadataFake(healthyTarget("a"), healthyTarget("b"), healthyTarget("c"))
	fake.rows["a"] = tableRows("a", 1)
	fake.errs["b"] = errors.New("boom")
	fake.rows["b"] = tableRows("b", 2)
	fake.rows["c"] = tableRows("c", 1)
	fake.install(scraper)

	first, err := scraper.ScrapeLogs(t.Context())
	require.Error(t, err)
	assert.Equal(t, map[string]int{"a": 1, "c": 1}, databasesOf(first))
	assert.Equal(t, []string{"a", "b", "c"}, fake.queried)

	delete(fake.errs, "b")
	fake.queried = nil
	tick(scraper, metadataRetryGap)
	second, err := scraper.ScrapeLogs(t.Context())
	require.NoError(t, err)
	assert.Equal(t, []string{"b"}, fake.queried)
	assert.Equal(t, map[string]int{"b": 2}, databasesOf(second))

	fake.queried = nil
	tick(scraper, metadataRetryGap)
	third, err := scraper.ScrapeLogs(t.Context())
	require.NoError(t, err)
	assert.Empty(t, fake.queried)
	assert.Equal(t, 0, third.LogRecordCount())
}

func TestTableMetadataFailedDatabaseKeepsRetryingUntilFullRun(t *testing.T) {
	scraper := newTableMetadataScraper(t)
	fake := newMetadataFake(healthyTarget("a"), healthyTarget("b"))
	fake.rows["a"] = tableRows("a", 1)
	fake.errs["b"] = errors.New("boom")
	fake.install(scraper)

	_, err := scraper.ScrapeLogs(t.Context())
	require.Error(t, err)

	fake.queried = nil
	tick(scraper, metadataRetryGap)
	_, err = scraper.ScrapeLogs(t.Context())
	require.Error(t, err)
	assert.Equal(t, []string{"b"}, fake.queried)

	// Once the interval elapses the full run queries everything again.
	fake.queried = nil
	tick(scraper, 10*time.Minute)
	_, err = scraper.ScrapeLogs(t.Context())
	require.Error(t, err)
	assert.Equal(t, []string{"a", "b"}, fake.queried)
}

func TestTableMetadataListingFailureIsRetriedNextTick(t *testing.T) {
	scraper := newTableMetadataScraper(t)
	fake := newMetadataFake(healthyTarget("a"))
	fake.rows["a"] = tableRows("a", 1)
	fake.listErr = errors.New("cannot list")
	fake.install(scraper)

	_, err := scraper.ScrapeLogs(t.Context())
	require.Error(t, err)

	fake.listErr = nil
	tick(scraper, metadataRetryGap)
	actual, err := scraper.ScrapeLogs(t.Context())
	require.NoError(t, err)
	assert.Equal(t, 1, actual.LogRecordCount())
	assert.Equal(t, 2, fake.listCalls)
}

func TestTableMetadataSkippedDatabaseIsNotRetriedBeforeNextInterval(t *testing.T) {
	scraper := newTableMetadataScraper(t)
	fake := newMetadataFake(healthyTarget("a"), metadataTargetRow("old", 120, 15, 2))
	fake.rows["a"] = tableRows("a", 1)
	fake.install(scraper)

	_, err := scraper.ScrapeLogs(t.Context())
	require.Error(t, err)
	assert.Equal(t, 1, fake.listCalls)

	tick(scraper, metadataRetryGap)
	actual, err := scraper.ScrapeLogs(t.Context())
	require.NoError(t, err)
	assert.Equal(t, 0, actual.LogRecordCount())
	assert.Equal(t, 1, fake.listCalls)
}

func TestTableMetadataCancelledDatabasesAreRetried(t *testing.T) {
	scraper := newTableMetadataScraper(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	fake := newMetadataFake(healthyTarget("a"), healthyTarget("b"))
	fake.rows["a"] = tableRows("a", 1)
	fake.rows["b"] = tableRows("b", 1)
	fake.onQuery = func(context.Context, string) { cancel() }
	fake.install(scraper)

	_, err := scraper.ScrapeLogs(ctx)
	require.ErrorContains(t, err, context.Canceled.Error())

	fake.onQuery = nil
	fake.queried = nil
	tick(scraper, metadataRetryGap)
	actual, err := scraper.ScrapeLogs(t.Context())
	require.NoError(t, err)
	assert.Equal(t, []string{"a", "b"}, fake.queried, "a result read under a cancelled context may be partial, so it is read again")
	assert.Equal(t, map[string]int{"a": 1, "b": 1}, databasesOf(actual))
}

func TestViewMetadataRetriesOnlyFailedDatabases(t *testing.T) {
	scraper := newViewMetadataScraper(t)
	fake := newMetadataFake(healthyTarget("a"), healthyTarget("b"))
	fake.rows["a"] = viewRows("a", 1)
	fake.errs["b"] = errors.New("boom")
	fake.rows["b"] = viewRows("b", 1)
	fake.install(scraper)

	first, err := scraper.ScrapeLogs(t.Context())
	require.Error(t, err)
	assert.Equal(t, map[string]int{"a": 1}, databasesOf(first))

	delete(fake.errs, "b")
	fake.queried = nil
	tick(scraper, metadataRetryGap)
	second, err := scraper.ScrapeLogs(t.Context())
	require.NoError(t, err)
	assert.Equal(t, []string{"b"}, fake.queried)
	assert.Equal(t, map[string]int{"b": 1}, databasesOf(second))
}

func TestMetadataScrapeRespectsListingFilter(t *testing.T) {
	scraper := newTableMetadataScraper(t)
	scraper.databaseFilter = newDatabaseFilter(&Config{Databases: []string{"a"}})
	var listSQL string
	var listArgs []any
	scraper.clientProviderFunc = func(_ sqlquery.Db, query string, _ *zap.Logger, _ sqlquery.TelemetryConfig) sqlquery.DbClient {
		return queryRowsFuncClient{queryRowsFunc: func(_ context.Context, args ...any) ([]sqlquery.StringMap, error) {
			listSQL, listArgs = query, args
			return nil, nil
		}}
	}
	targets, err := scraper.listMetadataTargets(t.Context())
	require.NoError(t, err)
	assert.Empty(t, targets)
	assert.Contains(t, listSQL, "@includeDatabase0")
	assert.Equal(t, []any{sql.Named("includeDatabase0", "a")}, listArgs)
}

func TestListMetadataTargets(t *testing.T) {
	t.Run("parses rows", func(t *testing.T) {
		scraper := newTableMetadataScraper(t)
		fake := newMetadataFake(metadataTargetRow("a", 150, 15, 2), metadataTargetRow("b", 120, 12, 5))
		fake.install(scraper)
		targets, err := scraper.listMetadataTargets(t.Context())
		require.NoError(t, err)
		assert.Equal(t, []metadataTarget{
			{name: "a", compatLevel: 150, majorVersion: 15, engineEdition: 2},
			{name: "b", compatLevel: 120, majorVersion: 12, engineEdition: 5},
		}, targets)
	})

	t.Run("missing version columns become unknown", func(t *testing.T) {
		scraper := newTableMetadataScraper(t)
		fake := newMetadataFake(sqlquery.StringMap{"database_name": "a", "compatibility_level": "150"})
		fake.install(scraper)
		targets, err := scraper.listMetadataTargets(t.Context())
		require.NoError(t, err)
		require.Len(t, targets, 1)
		assert.Equal(t, 0, targets[0].majorVersion)
		assert.NotEmpty(t, metadataSkipReason(targets[0]))
	})

	t.Run("query error", func(t *testing.T) {
		scraper := newTableMetadataScraper(t)
		fake := newMetadataFake()
		fake.listErr = errors.New("nope")
		fake.install(scraper)
		_, err := scraper.listMetadataTargets(t.Context())
		require.ErrorContains(t, err, "nope")
	})

	t.Run("query text", func(t *testing.T) {
		for _, want := range []string{"compatibility_level", "ProductMajorVersion", "ORDER BY [name]", "[database_id] = DB_ID()"} {
			assert.Contains(t, listMetadataTargetsQuery, want)
		}
	})
}

func TestMetadataSkipReason(t *testing.T) {
	tests := []struct {
		name     string
		target   metadataTarget
		contains string
	}{
		{"2016 is below the floor", metadataTarget{"d", 130, 13, 2}, "2017"},
		{"2017 level 130 is eligible", metadataTarget{"d", 130, 14, 2}, ""},
		{"2019 level 120 is skipped", metadataTarget{"d", 120, 15, 2}, "120"},
		{"2022 level 160 is eligible", metadataTarget{"d", 160, 16, 2}, ""},
		{"Azure SQL Database major 12 level 150 is eligible", metadataTarget{"d", 150, 12, 5}, ""},
		{"Managed Instance level 120 is skipped", metadataTarget{"d", 120, 12, 8}, "130"},
		{"unknown major version is skipped", metadataTarget{"d", 150, 0, 2}, "could not determine"},
		{"unknown level is skipped", metadataTarget{"d", 0, 15, 2}, "could not determine"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reason := metadataSkipReason(tt.target)
			if tt.contains == "" {
				assert.Empty(t, reason)
				return
			}
			assert.Contains(t, reason, tt.contains)
		})
	}
}

func openTestDatabase(t *testing.T, scraper *sqlServerScraperHelper, fake *metadataFake, name string, timeout time.Duration) (*databaseSession, error) {
	t.Helper()
	fake.install(scraper)
	return scraper.openDatabase(t.Context(), name, timeout)
}

func TestDatabaseSession(t *testing.T) {
	t.Run("switches database and restores it afterwards", func(t *testing.T) {
		scraper := newTableMetadataScraper(t)
		fake := newMetadataFake()
		fake.rows["AdventureWorks"] = tableRows("AdventureWorks", 1)
		session, err := openTestDatabase(t, scraper, fake, "AdventureWorks", 60*time.Second)
		require.NoError(t, err)
		_, err = session.run(t.Context(), scraper.sqlQuery)
		require.NoError(t, err)
		session.close(t.Context())

		assert.Equal(t, []string{
			"OPEN",
			currentDatabaseQuery,
			"USE [AdventureWorks]; SET LOCK_TIMEOUT 60000;",
			"query AdventureWorks",
			"USE [master]; SET LOCK_TIMEOUT -1;",
			"RELEASE discard=false",
		}, fake.events)
		assert.Equal(t, "master", fake.currentDB)
		assert.Equal(t, -1, fake.lockTimeout)
	})

	t.Run("azure sql database has no USE", func(t *testing.T) {
		scraper := newTableMetadataScraper(t)
		scraper.dbEdition = "azure_sql_database"
		fake := newMetadataFake()
		session, err := openTestDatabase(t, scraper, fake, "db", 5*time.Second)
		require.NoError(t, err)
		session.close(t.Context())
		assert.Equal(t, []string{
			"OPEN",
			"SET LOCK_TIMEOUT 5000;",
			"SET LOCK_TIMEOUT -1;",
			"RELEASE discard=false",
		}, fake.events)
	})

	t.Run("escapes closing bracket in both directions", func(t *testing.T) {
		scraper := newTableMetadataScraper(t)
		fake := newMetadataFake()
		fake.originalDB = "m]x"
		fake.currentDB = "m]x"
		session, err := openTestDatabase(t, scraper, fake, "a]b", time.Second)
		require.NoError(t, err)
		session.close(t.Context())
		assert.Contains(t, fake.events, "USE [a]]b]; SET LOCK_TIMEOUT 1000;")
		assert.Contains(t, fake.events, "USE [m]]x]; SET LOCK_TIMEOUT -1;")
		assert.Equal(t, "m]x", fake.currentDB)
	})

	t.Run("lock timeout is at least one millisecond", func(t *testing.T) {
		scraper := newTableMetadataScraper(t)
		fake := newMetadataFake()
		session, err := openTestDatabase(t, scraper, fake, "a", 500*time.Microsecond)
		require.NoError(t, err)
		session.close(t.Context())
		assert.Contains(t, fake.events, "USE [a]; SET LOCK_TIMEOUT 1;")
	})

	t.Run("each statement gets a deadline no later than the timeout", func(t *testing.T) {
		scraper := newTableMetadataScraper(t)
		fake := newMetadataFake()
		session, err := openTestDatabase(t, scraper, fake, "a", 45*time.Second)
		require.NoError(t, err)
		_, err = session.run(t.Context(), scraper.sqlQuery)
		require.NoError(t, err)
		session.close(t.Context())
		remaining := time.Until(fake.deadlines["a"])
		assert.Positive(t, remaining)
		assert.LessOrEqual(t, remaining, 45*time.Second)
	})

	t.Run("a shorter parent deadline wins", func(t *testing.T) {
		scraper := newTableMetadataScraper(t)
		fake := newMetadataFake()
		session, err := openTestDatabase(t, scraper, fake, "a", time.Hour)
		require.NoError(t, err)
		parent, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		_, err = session.run(parent, scraper.sqlQuery)
		require.NoError(t, err)
		session.close(t.Context())
		assert.LessOrEqual(t, time.Until(fake.deadlines["a"]), time.Minute)
	})

	t.Run("a failed query discards the connection without restoring", func(t *testing.T) {
		scraper := newTableMetadataScraper(t)
		fake := newMetadataFake()
		fake.errs["a"] = errors.New("sql: Scan error on column index 3")
		session, err := openTestDatabase(t, scraper, fake, "a", time.Second)
		require.NoError(t, err)
		_, err = session.run(t.Context(), scraper.sqlQuery)
		require.ErrorContains(t, err, `database "a"`)
		require.ErrorContains(t, err, "Scan error")
		session.close(t.Context())
		assert.Equal(t, "RELEASE discard=true", fake.events[len(fake.events)-1])
		assert.NotContains(t, fake.events, "USE [master]; SET LOCK_TIMEOUT -1;")
	})

	t.Run("a failed restore discards the connection", func(t *testing.T) {
		scraper := newTableMetadataScraper(t)
		fake := newMetadataFake()
		fake.restoreErr = errors.New("connection reset")
		session, err := openTestDatabase(t, scraper, fake, "a", time.Second)
		require.NoError(t, err)
		session.close(t.Context())
		assert.Equal(t, "RELEASE discard=true", fake.events[len(fake.events)-1])
	})

	t.Run("a failed switch discards the connection and names the grant", func(t *testing.T) {
		scraper := newTableMetadataScraper(t)
		fake := newMetadataFake()
		fake.setupErr["a"] = mssql.Error{Number: 4060, Message: "Cannot open database"}
		_, err := openTestDatabase(t, scraper, fake, "a", time.Second)
		require.ErrorContains(t, err, `database "a"`)
		require.ErrorContains(t, err, "CONNECT ANY DATABASE")
		assert.Equal(t, "RELEASE discard=true", fake.events[len(fake.events)-1])
	})

	t.Run("no connection available", func(t *testing.T) {
		scraper := newTableMetadataScraper(t)
		fake := newMetadataFake()
		fake.openErr = errors.New("pool closed")
		_, err := openTestDatabase(t, scraper, fake, "a", time.Second)
		require.ErrorContains(t, err, `database "a"`)
		require.ErrorContains(t, err, "pool closed")
	})

	t.Run("tolerates the null warning", func(t *testing.T) {
		scraper := newTableMetadataScraper(t)
		fake := newMetadataFake()
		fake.rows["a"] = tableRows("a", 2)
		fake.nullWarnDB["a"] = true
		session, err := openTestDatabase(t, scraper, fake, "a", time.Second)
		require.NoError(t, err)
		rows, err := session.run(t.Context(), scraper.sqlQuery)
		require.NoError(t, err)
		assert.Len(t, rows, 2)
		session.close(t.Context())
		assert.Equal(t, "RELEASE discard=false", fake.events[len(fake.events)-1])
	})
}

// A scrape must leave no session state behind, whatever happened in each database, and
// every connection it opened must be released.
func TestMetadataScrapeLeavesNoSessionState(t *testing.T) {
	scraper := newTableMetadataScraper(t)
	fake := newMetadataFake(healthyTarget("a"), healthyTarget("b"), healthyTarget("c"))
	fake.rows["a"] = tableRows("a", 1)
	fake.probe["c"] = "1"
	fake.errs["b"] = errors.New("boom")
	fake.install(scraper)

	_, err := scraper.ScrapeLogs(t.Context())
	require.Error(t, err)

	opens, releases := 0, 0
	for _, event := range fake.events {
		switch {
		case event == "OPEN":
			opens++
		case strings.HasPrefix(event, "RELEASE"):
			releases++
		}
	}
	assert.Equal(t, 3, opens)
	assert.Equal(t, opens, releases)
	// The failing database's connection is discarded; the healthy ones are restored.
	assert.Equal(t, 1, countEvents(fake.events, "RELEASE discard=true"))
	assert.Equal(t, 2, countEvents(fake.events, "USE [master]; SET LOCK_TIMEOUT -1;"))
}

// The permission probe must run in the database it asks about, on the same connection.
func TestMetadataProbeRunsInsideTheDatabaseSession(t *testing.T) {
	scraper := newTableMetadataScraper(t)
	fake := newMetadataFake(healthyTarget("a"))
	fake.probe["a"] = "1"
	fake.install(scraper)

	_, err := scraper.ScrapeLogs(t.Context())
	require.NoError(t, err)
	assert.Equal(t, []string{
		"OPEN",
		currentDatabaseQuery,
		"USE [a]; SET LOCK_TIMEOUT 60000;",
		"query a",
		"probe a",
		"USE [master]; SET LOCK_TIMEOUT -1;",
		"RELEASE discard=false",
	}, fake.events)
}

func countEvents(events []string, want string) int {
	n := 0
	for _, e := range events {
		if e == want {
			n++
		}
	}
	return n
}

func TestClassifyMetadataError(t *testing.T) {
	cause := errors.New("plain")
	tests := []struct {
		name     string
		err      error
		contains string
	}{
		{"deadline", context.DeadlineExceeded, "did not finish within 1m0s"},
		{"lock timeout", mssql.Error{Number: 1222, Message: "Lock request time out period exceeded."}, "did not finish within 1m0s"},
		{"permission 916", mssql.Error{Number: 916, Message: "not able to access"}, "CONNECT ANY DATABASE"},
		{"permission 297", mssql.Error{Number: 297, Message: "user does not have permission"}, "VIEW ANY DEFINITION"},
		{"cannot open database", mssql.Error{Number: 4060, Message: "Cannot open database"}, "CONNECT ANY DATABASE"},
		{"other error", cause, "plain"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := classifyMetadataError(tt.err, time.Minute)
			require.Error(t, got)
			assert.Contains(t, got.Error(), tt.contains)
			assert.NotContains(t, got.Error(), "VIEW SERVER STATE")
			assert.NotContains(t, got.Error(), "VIEW DATABASE STATE")
			if sqlErr, ok := errors.AsType[mssql.Error](tt.err); ok {
				assert.ErrorAs(t, got, &sqlErr)
			} else {
				assert.ErrorIs(t, got, tt.err)
			}
		})
	}
	assert.Equal(t, cause, classifyMetadataError(cause, time.Minute))
}

func TestTrimToCap(t *testing.T) {
	rows := func(n int) []sqlquery.StringMap { return tableRows("a", n) }
	tests := []struct {
		name      string
		in        int
		wantLen   int
		truncated bool
	}{
		{"below", 1, 1, false},
		{"equal", 2, 2, false},
		{"above", 3, 2, true},
		{"zero rows", 0, 0, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, truncated := trimToCap(rows(tt.in), 2)
			assert.Len(t, got, tt.wantLen)
			assert.Equal(t, tt.truncated, truncated)
		})
	}
}

func TestTableMetadataRetryObeysSpacing(t *testing.T) {
	scraper := newTableMetadataScraper(t)
	fake := newMetadataFake(healthyTarget("a"))
	fake.errs["a"] = errors.New("boom")
	fake.install(scraper)

	_, err := scraper.ScrapeLogs(t.Context())
	require.Error(t, err)
	require.Len(t, fake.queried, 1)

	// Still failing: the clock moves in steps, and the database is only queried again
	// once a full gap has passed since the last attempt.
	for _, step := range []struct {
		advance time.Duration
		queried int
	}{
		{30 * time.Second, 1},
		{29 * time.Second, 1},
		{time.Second, 2},
		{30 * time.Second, 2},
		{30 * time.Second, 3},
	} {
		tick(scraper, step.advance)
		before := len(fake.queried)
		_, err = scraper.ScrapeLogs(t.Context())
		assert.Equal(t, step.queried > before, err != nil, "an attempt reports the failure, a wait reports nothing")
		assert.Len(t, fake.queried, step.queried, "after advancing %s", step.advance)
	}
}

func TestTableMetadataRetryGapIsCappedByTheInterval(t *testing.T) {
	scraper := newTableMetadataScraper(t)
	scraper.config.TableMetadataCollection.CollectionInterval = 20 * time.Second
	fake := newMetadataFake(healthyTarget("a"))
	fake.errs["a"] = errors.New("boom")
	fake.install(scraper)
	_, err := scraper.ScrapeLogs(t.Context())
	require.Error(t, err)

	tick(scraper, 19*time.Second)
	_, err = scraper.ScrapeLogs(t.Context())
	require.NoError(t, err)
	assert.Len(t, fake.queried, 1)

	tick(scraper, time.Second)
	_, err = scraper.ScrapeLogs(t.Context())
	require.Error(t, err)
	assert.Len(t, fake.queried, 2)
}

func TestTableMetadataListingFailureObeysSpacing(t *testing.T) {
	scraper := newTableMetadataScraper(t)
	fake := newMetadataFake(healthyTarget("a"))
	fake.rows["a"] = tableRows("a", 1)
	fake.listErr = errors.New("cannot list")
	fake.install(scraper)

	_, err := scraper.ScrapeLogs(t.Context())
	require.Error(t, err)

	tick(scraper, 30*time.Second)
	_, err = scraper.ScrapeLogs(t.Context())
	require.NoError(t, err)
	assert.Equal(t, 1, fake.listCalls)

	fake.listErr = nil
	tick(scraper, 30*time.Second)
	actual, err := scraper.ScrapeLogs(t.Context())
	require.NoError(t, err)
	assert.Equal(t, 2, fake.listCalls)
	assert.Equal(t, 1, actual.LogRecordCount())
}

func TestTableMetadataPermissionErrorIsNotRetried(t *testing.T) {
	for _, number := range []int32{229, 262, 297, 916} {
		t.Run(fmt.Sprint(number), func(t *testing.T) {
			scraper := newTableMetadataScraper(t)
			fake := newMetadataFake(healthyTarget("a"), healthyTarget("b"))
			fake.errs["a"] = mssql.Error{Number: number, Message: "denied"}
			fake.errs["b"] = errors.New("transient")
			fake.rows["a"] = tableRows("a", 1)
			fake.install(scraper)

			_, err := scraper.ScrapeLogs(t.Context())
			require.Error(t, err)

			delete(fake.errs, "b")
			fake.queried = nil
			tick(scraper, metadataRetryGap)
			_, err = scraper.ScrapeLogs(t.Context())
			require.NoError(t, err)
			assert.Equal(t, []string{"b"}, fake.queried)

			// The next full interval tries the database again.
			fake.queried = nil
			tick(scraper, 10*time.Minute)
			_, err = scraper.ScrapeLogs(t.Context())
			require.Error(t, err)
			assert.Equal(t, []string{"a", "b"}, fake.queried)
		})
	}
}

func TestTableMetadataOnlyPermissionErrorsMeanNoRetry(t *testing.T) {
	scraper := newTableMetadataScraper(t)
	fake := newMetadataFake(healthyTarget("a"))
	fake.errs["a"] = mssql.Error{Number: 916, Message: "denied"}
	fake.install(scraper)
	_, err := scraper.ScrapeLogs(t.Context())
	require.Error(t, err)

	fake.queried = nil
	tick(scraper, 5*time.Minute)
	actual, err := scraper.ScrapeLogs(t.Context())
	require.NoError(t, err)
	assert.Empty(t, fake.queried)
	assert.Equal(t, 0, actual.LogRecordCount())
}

func TestTableMetadataProbeErrorIsRetried(t *testing.T) {
	scraper := newTableMetadataScraper(t)
	fake := newMetadataFake(healthyTarget("a"))
	fake.probeErr["a"] = errors.New("probe failed")
	fake.install(scraper)
	_, err := scraper.ScrapeLogs(t.Context())
	require.Error(t, err)

	fake.queried = nil
	delete(fake.probeErr, "a")
	fake.probe["a"] = "1"
	tick(scraper, metadataRetryGap)
	_, err = scraper.ScrapeLogs(t.Context())
	require.NoError(t, err)
	assert.Equal(t, []string{"a"}, fake.queried)

	// Success cleared the retry state.
	fake.queried = nil
	tick(scraper, metadataRetryGap)
	_, err = scraper.ScrapeLogs(t.Context())
	require.NoError(t, err)
	assert.Empty(t, fake.queried)
}

func TestTableMetadataSuccessAfterRetryClearsState(t *testing.T) {
	scraper := newTableMetadataScraper(t)
	fake := newMetadataFake(healthyTarget("a"), healthyTarget("b"))
	fake.rows["a"] = tableRows("a", 1)
	fake.rows["b"] = tableRows("b", 1)
	fake.errs["b"] = errors.New("boom")
	fake.install(scraper)
	_, err := scraper.ScrapeLogs(t.Context())
	require.Error(t, err)

	delete(fake.errs, "b")
	tick(scraper, metadataRetryGap)
	retry, err := scraper.ScrapeLogs(t.Context())
	require.NoError(t, err)
	assert.Equal(t, map[string]int{"b": 1}, databasesOf(retry))
	assert.Empty(t, scraper.retryDatabases)
	assert.False(t, scraper.retryAllDatabases)

	fake.queried = nil
	listCalls := fake.listCalls
	tick(scraper, metadataRetryGap)
	again, err := scraper.ScrapeLogs(t.Context())
	require.NoError(t, err)
	assert.Equal(t, 0, again.LogRecordCount())
	assert.Empty(t, fake.queried)
	assert.Equal(t, listCalls, fake.listCalls)
}

// A driver that stops delivering rows when the deadline passes ends the row loop without an
// error, so the receiver must check the context itself. Rows read before the deadline are a
// partial result and must not be emitted as if complete.
func TestTableMetadataTimeoutMidStreamIsAnError(t *testing.T) {
	scraper := newTableMetadataScraper(t)
	scraper.config.TableMetadataCollection.QueryTimeout = time.Millisecond
	fake := newMetadataFake(healthyTarget("a"), healthyTarget("b"))
	fake.rows["a"] = tableRows("a", 3)
	fake.rows["b"] = tableRows("b", 2)
	fake.onQuery = func(ctx context.Context, db string) {
		if db == "a" {
			<-ctx.Done()
		}
	}
	fake.install(scraper)

	logs, err := scraper.ScrapeLogs(t.Context())
	require.Error(t, err)
	assert.Contains(t, err.Error(), `database "a"`)
	assert.Contains(t, err.Error(), "did not finish within 1ms")
	assert.NotContains(t, databasesOf(logs), "a", "a partial result is not emitted")
}

func TestParseTableMetadataColumnsOmitsAbsentSizeKeys(t *testing.T) {
	raw := `[` +
		`{"name":"id","data_type":"int","nullable":false},` +
		`{"name":"name","data_type":"nvarchar","max_length":100,"nullable":true},` +
		`{"name":"amount","data_type":"decimal","precision":18,"scale":4,"nullable":true},` +
		`{"name":"flag","data_type":"char","max_length":0,"nullable":true},` +
		`{"name":"ts","data_type":"datetime2","scale":3,"nullable":true}` +
		`]`
	columns, err := parseTableMetadataColumns(raw)
	require.NoError(t, err)
	require.Len(t, columns, 5)

	id := columns[0].(map[string]any)
	assert.NotContains(t, id, "max_length")
	assert.NotContains(t, id, "precision")
	assert.NotContains(t, id, "scale")

	name := columns[1].(map[string]any)
	assert.Equal(t, int32(100), name["max_length"])
	assert.NotContains(t, name, "precision")
	assert.NotContains(t, name, "scale")

	amount := columns[2].(map[string]any)
	assert.NotContains(t, amount, "max_length")
	assert.Equal(t, int32(18), amount["precision"])
	assert.Equal(t, int32(4), amount["scale"])

	// A real zero stays present; only a missing key is dropped.
	zero := columns[3].(map[string]any)
	assert.Equal(t, int32(0), zero["max_length"])

	ts := columns[4].(map[string]any)
	assert.NotContains(t, ts, "precision")
	assert.Equal(t, int32(3), ts["scale"])
}
