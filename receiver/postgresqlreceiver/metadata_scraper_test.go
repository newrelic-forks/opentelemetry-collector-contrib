// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package postgresqlreceiver

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/lib/pq"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/receiver/receivertest"
	"go.opentelemetry.io/collector/scraper/scrapererror"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/open-telemetry/opentelemetry-collector-contrib/extension/dbauth"
	"github.com/open-telemetry/opentelemetry-collector-contrib/receiver/postgresqlreceiver/internal/metadata"
)

// metadataTestFactory hands out one mock client per database.
type metadataTestFactory struct {
	clients   map[string]*mockClient
	getErr    map[string]error
	requested []string
}

func (f *metadataTestFactory) getClient(_ context.Context, database string) (client, error) {
	f.requested = append(f.requested, database)
	if err := f.getErr[database]; err != nil {
		return nil, err
	}
	c, ok := f.clients[database]
	if !ok {
		return nil, fmt.Errorf("no test client for %q", database)
	}
	return c, nil
}

func (*metadataTestFactory) setCredentialProvider(dbauth.Provider) {}

func (*metadataTestFactory) close() error { return nil }

func (f *metadataTestFactory) add(database string) *mockClient {
	c := new(mockClient)
	c.On("Close").Return(nil)
	if f.clients == nil {
		f.clients = map[string]*mockClient{}
	}
	f.clients[database] = c
	return c
}

type metadataHarness struct {
	scraper *postgreSQLScraper
	factory *metadataTestFactory
	clock   *fakeClock
	logs    *observer.ObservedLogs
}

func newMetadataHarness(t *testing.T, mod func(*Config), databases ...string) *metadataHarness {
	t.Helper()
	cfg := createDefaultConfig().(*Config)
	cfg.Databases = databases
	cfg.LogsBuilderConfig.Events.DbServerTableMetadata.Enabled = true
	cfg.LogsBuilderConfig.Events.DbServerViewMetadata.Enabled = true
	if mod != nil {
		mod(cfg)
	}
	core, observed := observer.New(zapcore.DebugLevel)
	settings := receivertest.NewNopSettings(metadata.Type)
	settings.Logger = zap.New(core)

	f := &metadataTestFactory{getErr: map[string]error{}}
	for _, db := range databases {
		f.add(db)
	}
	s, err := newPostgreSQLScraper(settings, cfg, f, newCache(1), newTTLCache[string](1, time.Second))
	require.NoError(t, err)
	clock := newFakeClock()
	s.now = clock.Now
	// Drop the constructor's feature gate notice so tests assert only on collection logs.
	observed.TakeAll()
	return &metadataHarness{scraper: s, factory: f, clock: clock, logs: observed}
}

func (h *metadataHarness) cfg() *Config { return h.scraper.config }

func (h *metadataHarness) warnings() []observer.LoggedEntry {
	return h.logs.FilterLevelExact(zapcore.WarnLevel).All()
}

func records(logs plog.Logs) []plog.LogRecord {
	var out []plog.LogRecord
	for i := 0; i < logs.ResourceLogs().Len(); i++ {
		sls := logs.ResourceLogs().At(i).ScopeLogs()
		for j := 0; j < sls.Len(); j++ {
			recs := sls.At(j).LogRecords()
			for k := 0; k < recs.Len(); k++ {
				out = append(out, recs.At(k))
			}
		}
	}
	return out
}

func tableRow(name string) tableMetadataRow {
	return tableMetadataRow{
		tableID: 1, schemaName: "public", tableName: name,
		columns:     `[{"name":"id","data_type":"integer","nullable":false}]`,
		indexes:     `[{"name":"idx_a","definition":"CREATE INDEX idx_a ON t (a)","is_unique":true}]`,
		foreignKeys: `[{"name":"fk_a","definition":"FOREIGN KEY (a) REFERENCES u(id)"}]`,
		tableOwner:  "owner", schemaOwner: "sowner",
	}
}

func tableRows(n int) []tableMetadataRow {
	rows := make([]tableMetadataRow, n)
	for i := range rows {
		rows[i] = tableRow(fmt.Sprintf("t%03d", i))
	}
	return rows
}

func viewRow(name string) tableMetadataRow {
	return tableMetadataRow{
		tableID: 9, schemaName: "public", tableName: name,
		columns: `[{"name":"id","data_type":"integer","nullable":true}]`, definition: "SELECT 1",
	}
}

// expectTables registers the table query with the default config values (cap 300, plus one).
func expectTables(c *mockClient, rows []tableMetadataRow, err error) *mock.Call {
	return c.On("getTableMetadata", mock.Anything, int64(301), int64(50), time.Minute).Return(rows, err)
}

func expectViews(c *mockClient, limit int64, rows []tableMetadataRow, err error) *mock.Call {
	return c.On("getViewMetadata", mock.Anything, limit, time.Minute).Return(rows, err)
}

func withVersion(c *mockClient, v int) { c.On("getServerVersionNum", mock.Anything).Return(v, nil) }

func TestScrapeTableMetadataSuccess(t *testing.T) {
	h := newMetadataHarness(t, nil, "app")
	c := h.factory.clients["app"]
	withVersion(c, 160000)
	expectTables(c, []tableMetadataRow{tableRow("a"), tableRow("b")}, nil)

	logs, err := h.scraper.scrapeTableMetadata(t.Context(), h.cfg().TableMetadataCollection)
	require.NoError(t, err)
	recs := records(logs)
	require.Len(t, recs, 2)
	assert.Equal(t, "db.server.table_metadata", recs[0].EventName())
	ns, _ := recs[0].Attributes().Get("db.namespace")
	assert.Equal(t, "app|public", ns.Str())
}

func TestScrapeTableMetadataOmitsSizeAndRowEstimate(t *testing.T) {
	h := newMetadataHarness(t, nil, "app")
	c := h.factory.clients["app"]
	withVersion(c, 160000)
	expectTables(c, []tableMetadataRow{tableRow("a")}, nil)

	logs, err := h.scraper.scrapeTableMetadata(t.Context(), h.cfg().TableMetadataCollection)
	require.NoError(t, err)
	recs := records(logs)
	require.Len(t, recs, 1)
	for _, name := range []string{"postgresql.table.size", "postgresql.table.row_estimate"} {
		_, ok := recs[0].Attributes().Get(name)
		assert.False(t, ok, name)
	}
	_, ok := recs[0].Attributes().Get("postgresql.table.toast_table")
	assert.True(t, ok)
}

func TestScrapeTableMetadataEmitsIndexNamesAndForeignKeyObjects(t *testing.T) {
	h := newMetadataHarness(t, nil, "app")
	c := h.factory.clients["app"]
	withVersion(c, 160000)
	expectTables(c, []tableMetadataRow{tableRow("a")}, nil)

	logs, err := h.scraper.scrapeTableMetadata(t.Context(), h.cfg().TableMetadataCollection)
	require.NoError(t, err)
	rec := records(logs)[0]
	idx, ok := rec.Attributes().Get("postgresql.table.indexes")
	require.True(t, ok)
	name, _ := idx.Slice().At(0).Map().Get("name")
	assert.Equal(t, "idx_a", name.Str())
	fk, ok := rec.Attributes().Get("postgresql.table.foreign_keys")
	require.True(t, ok)
	fkName, _ := fk.Slice().At(0).Map().Get("name")
	assert.Equal(t, "fk_a", fkName.Str())
	fkDef, _ := fk.Slice().At(0).Map().Get("definition")
	assert.Equal(t, "FOREIGN KEY (a) REFERENCES u(id)", fkDef.Str())
}

func TestScrapeTableMetadataNullFields(t *testing.T) {
	h := newMetadataHarness(t, nil, "app")
	c := h.factory.clients["app"]
	withVersion(c, 160000)
	row := tableRow("a")
	row.tableOwner, row.schemaOwner, row.toastTable = "", "", ""
	expectTables(c, []tableMetadataRow{row}, nil)

	logs, err := h.scraper.scrapeTableMetadata(t.Context(), h.cfg().TableMetadataCollection)
	require.NoError(t, err)
	assert.Len(t, records(logs), 1)
}

func TestScrapeViewMetadataSuccess(t *testing.T) {
	h := newMetadataHarness(t, nil, "app")
	expectViews(h.factory.clients["app"], 1001, []tableMetadataRow{viewRow("v")}, nil)

	logs, err := h.scraper.scrapeViewMetadata(t.Context(), h.cfg().ViewMetadataCollection)
	require.NoError(t, err)
	recs := records(logs)
	require.Len(t, recs, 1)
	assert.Equal(t, "db.server.view_metadata", recs[0].EventName())
	def, _ := recs[0].Attributes().Get("postgresql.view.definition")
	assert.Equal(t, "SELECT 1", def.Str())
}

func TestScrapeTableMetadataEmpty(t *testing.T) {
	h := newMetadataHarness(t, nil, "app")
	c := h.factory.clients["app"]
	withVersion(c, 160000)
	expectTables(c, nil, nil)

	logs, err := h.scraper.scrapeTableMetadata(t.Context(), h.cfg().TableMetadataCollection)
	require.NoError(t, err)
	assert.Empty(t, records(logs))
	assert.Empty(t, h.warnings())
}

func TestScrapeTableMetadataQueryErrorNamesDatabase(t *testing.T) {
	h := newMetadataHarness(t, nil, "app")
	c := h.factory.clients["app"]
	withVersion(c, 160000)
	expectTables(c, nil, errors.New("boom"))

	_, err := h.scraper.scrapeTableMetadata(t.Context(), h.cfg().TableMetadataCollection)
	require.ErrorContains(t, err, `table metadata for database "app"`)
	require.ErrorContains(t, err, "boom")
}

func TestScrapeTableMetadataInsufficientPrivilegeIsCalledOut(t *testing.T) {
	h := newMetadataHarness(t, nil, "app")
	c := h.factory.clients["app"]
	withVersion(c, 160000)
	expectTables(c, nil, &pq.Error{Code: "42501", Message: "permission denied"})

	_, err := h.scraper.scrapeTableMetadata(t.Context(), h.cfg().TableMetadataCollection)
	require.ErrorContains(t, err, "insufficient_privilege")
	require.ErrorContains(t, err, `"app"`)
}

func TestScrapeTableMetadataScanErrorNamesDatabaseKeepsRowsNoRetry(t *testing.T) {
	h := newMetadataHarness(t, nil, "app")
	c := h.factory.clients["app"]
	withVersion(c, 160000)
	expectTables(c, []tableMetadataRow{tableRow("a")}, fmt.Errorf("%w: bad value", errMetadataRowScan))

	logs, err := h.scraper.scrapeTableMetadata(t.Context(), h.cfg().TableMetadataCollection)
	require.ErrorContains(t, err, `table metadata for database "app"`)
	assert.Len(t, records(logs), 1)

	h.clock.Advance(time.Minute)
	_, err = h.scraper.scrapeTableMetadata(t.Context(), h.cfg().TableMetadataCollection)
	require.NoError(t, err)
	c.AssertNumberOfCalls(t, "getTableMetadata", 1)
}

func TestScrapeTableMetadataParseErrorSkipsRowKeepsOthers(t *testing.T) {
	h := newMetadataHarness(t, nil, "app")
	c := h.factory.clients["app"]
	withVersion(c, 160000)
	bad := tableRow("bad")
	bad.columns = "{"
	expectTables(c, []tableMetadataRow{bad, tableRow("good")}, nil)

	logs, err := h.scraper.scrapeTableMetadata(t.Context(), h.cfg().TableMetadataCollection)
	require.ErrorContains(t, err, "parse columns of table public.bad")
	require.ErrorContains(t, err, `database "app"`)
	assert.Len(t, records(logs), 1)
}

func TestScrapeTableMetadataConnectErrorNamesDatabase(t *testing.T) {
	h := newMetadataHarness(t, nil, "app")
	h.factory.getErr["app"] = errors.New("refused")

	_, err := h.scraper.scrapeTableMetadata(t.Context(), h.cfg().TableMetadataCollection)
	require.ErrorContains(t, err, `table metadata for database "app"`)
	require.ErrorContains(t, err, "refused")
}

// One database that cannot be reached must not discard what the others returned: the
// scrape helper drops the payload of an error that is not marked partial.
func TestScrapeTableMetadataConnectErrorKeepsOtherDatabases(t *testing.T) {
	h := newMetadataHarness(t, nil, "a", "b")
	h.factory.getErr["b"] = errors.New("refused")
	ca := h.factory.clients["a"]
	withVersion(ca, 160000)
	expectTables(ca, []tableMetadataRow{tableRow("t")}, nil)

	logs, err := h.scraper.scrapeTableMetadata(t.Context(), h.cfg().TableMetadataCollection)
	require.ErrorContains(t, err, `database "b"`)
	assert.True(t, scrapererror.IsPartialScrapeError(err), "a connect failure is a partial error")
	assert.Len(t, records(logs), 1)
}

func TestScrapeViewMetadataQueryErrorNamesDatabase(t *testing.T) {
	h := newMetadataHarness(t, nil, "app")
	expectViews(h.factory.clients["app"], 1001, nil, errors.New("boom"))

	_, err := h.scraper.scrapeViewMetadata(t.Context(), h.cfg().ViewMetadataCollection)
	require.ErrorContains(t, err, `view metadata for database "app"`)
}

func TestScrapeViewMetadataInsufficientPrivilegeIsCalledOut(t *testing.T) {
	h := newMetadataHarness(t, nil, "app")
	expectViews(h.factory.clients["app"], 1001, nil, &pq.Error{Code: "42501"})

	_, err := h.scraper.scrapeViewMetadata(t.Context(), h.cfg().ViewMetadataCollection)
	require.ErrorContains(t, err, "insufficient_privilege")
}

func TestScrapeViewMetadataParseErrorSkipsRowKeepsOthers(t *testing.T) {
	h := newMetadataHarness(t, nil, "app")
	bad := viewRow("bad")
	bad.columns = "{"
	expectViews(h.factory.clients["app"], 1001, []tableMetadataRow{bad, viewRow("good")}, nil)

	logs, err := h.scraper.scrapeViewMetadata(t.Context(), h.cfg().ViewMetadataCollection)
	require.ErrorContains(t, err, "parse columns of view public.bad")
	assert.Len(t, records(logs), 1)
}

func TestScrapeTableMetadataCancelledBeforeStart(t *testing.T) {
	h := newMetadataHarness(t, nil, "app")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	_, err := h.scraper.scrapeTableMetadata(ctx, h.cfg().TableMetadataCollection)
	require.ErrorContains(t, err, "context canceled")
	assert.Empty(t, h.factory.requested)
}

func TestScrapeTableMetadataCancelledBetweenDatabases(t *testing.T) {
	h := newMetadataHarness(t, nil, "a", "b")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ca := h.factory.clients["a"]
	withVersion(ca, 160000)
	expectTables(ca, []tableMetadataRow{tableRow("t")}, nil).Run(func(mock.Arguments) { cancel() })

	logs, err := h.scraper.scrapeTableMetadata(ctx, h.cfg().TableMetadataCollection)
	require.ErrorContains(t, err, "context canceled")
	assert.Len(t, records(logs), 1)
	assert.Equal(t, []string{"a"}, h.factory.requested)

	// The unfinished database is retried at the next tick; the finished one is not.
	h.factory.requested = nil
	cb := h.factory.clients["b"]
	expectTables(cb, []tableMetadataRow{tableRow("t")}, nil)
	h.clock.Advance(time.Second)
	logs, err = h.scraper.scrapeTableMetadata(t.Context(), h.cfg().TableMetadataCollection)
	require.NoError(t, err)
	assert.Len(t, records(logs), 1)
	assert.Equal(t, []string{"b"}, h.factory.requested)
}

func TestScrapeViewMetadataCancelledBetweenDatabases(t *testing.T) {
	h := newMetadataHarness(t, nil, "a", "b")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	expectViews(h.factory.clients["a"], 1001, []tableMetadataRow{viewRow("v")}, nil).Run(func(mock.Arguments) { cancel() })

	_, err := h.scraper.scrapeViewMetadata(ctx, h.cfg().ViewMetadataCollection)
	require.ErrorContains(t, err, "context canceled")
	assert.Equal(t, []string{"a"}, h.factory.requested)
}

func TestScrapeTableMetadataCapHitDropsExtraRow(t *testing.T) {
	h := newMetadataHarness(t, func(c *Config) { c.TableMetadataCollection.MaxTables = 3 }, "app")
	c := h.factory.clients["app"]
	withVersion(c, 160000)
	c.On("getTableMetadata", mock.Anything, int64(4), int64(50), time.Minute).Return(tableRows(4), nil)

	logs, err := h.scraper.scrapeTableMetadata(t.Context(), h.cfg().TableMetadataCollection)
	require.NoError(t, err)
	assert.Len(t, records(logs), 3)
	c.AssertExpectations(t)
}

func TestScrapeTableMetadataCapHitWarnsOncePerTruncatedDatabase(t *testing.T) {
	h := newMetadataHarness(t, func(c *Config) { c.TableMetadataCollection.MaxTables = 3 }, "a", "b", "c")
	for _, db := range []string{"a", "b", "c"} {
		c := h.factory.clients[db]
		withVersion(c, 160000)
		n := 4
		if db == "c" {
			n = 2
		}
		c.On("getTableMetadata", mock.Anything, int64(4), int64(50), time.Minute).Return(tableRows(n), nil)
	}

	logs, err := h.scraper.scrapeTableMetadata(t.Context(), h.cfg().TableMetadataCollection)
	require.NoError(t, err)
	// Each database is capped on its own: 3 + 3 + 2.
	assert.Len(t, records(logs), 8)
	warns := h.warnings()
	require.Len(t, warns, 2)
	assert.Equal(t, "a", warns[0].ContextMap()["database"])
	assert.EqualValues(t, 3, warns[0].ContextMap()["cap"])
	assert.Equal(t, "b", warns[1].ContextMap()["database"])
}

func TestScrapeViewMetadataCapHitWarns(t *testing.T) {
	h := newMetadataHarness(t, func(c *Config) { c.ViewMetadataCollection.MaxViews = 2 }, "app")
	expectViews(h.factory.clients["app"], 3, []tableMetadataRow{viewRow("a"), viewRow("b"), viewRow("c")}, nil)

	logs, err := h.scraper.scrapeViewMetadata(t.Context(), h.cfg().ViewMetadataCollection)
	require.NoError(t, err)
	assert.Len(t, records(logs), 2)
	warns := h.warnings()
	require.Len(t, warns, 1)
	assert.EqualValues(t, 2, warns[0].ContextMap()["cap"])
}

func TestTrimToCap(t *testing.T) {
	got, truncated := trimToCap([]int{1, 2, 3}, 2)
	assert.Equal(t, []int{1, 2}, got)
	assert.True(t, truncated)

	got, truncated = trimToCap([]int{1, 2}, 2)
	assert.Equal(t, []int{1, 2}, got)
	assert.False(t, truncated)

	got, truncated = trimToCap([]int(nil), 2)
	assert.Empty(t, got)
	assert.False(t, truncated)
}

func TestScrapeTableMetadataSkipsBelowPostgres12(t *testing.T) {
	h := newMetadataHarness(t, nil, "app")
	c := h.factory.clients["app"]
	withVersion(c, 110000)

	logs, err := h.scraper.scrapeTableMetadata(t.Context(), h.cfg().TableMetadataCollection)
	require.NoError(t, err)
	assert.Empty(t, records(logs))
	c.AssertNotCalled(t, "getTableMetadata", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	warns := h.warnings()
	require.Len(t, warns, 1)
	assert.Equal(t, "app", warns[0].ContextMap()["database"])
	assert.EqualValues(t, 110000, warns[0].ContextMap()["server_version_num"])
}

func TestScrapeTableMetadataBelowFloorIsNotRetried(t *testing.T) {
	h := newMetadataHarness(t, nil, "app")
	c := h.factory.clients["app"]
	withVersion(c, 110000)

	_, err := h.scraper.scrapeTableMetadata(t.Context(), h.cfg().TableMetadataCollection)
	require.NoError(t, err)
	h.clock.Advance(retrySpacing)
	_, err = h.scraper.scrapeTableMetadata(t.Context(), h.cfg().TableMetadataCollection)
	require.NoError(t, err)
	c.AssertNumberOfCalls(t, "getServerVersionNum", 1)
}

func TestScrapeTableMetadataRunsAtPostgres12(t *testing.T) {
	h := newMetadataHarness(t, nil, "app")
	c := h.factory.clients["app"]
	withVersion(c, 120000)
	expectTables(c, []tableMetadataRow{tableRow("a")}, nil)

	logs, err := h.scraper.scrapeTableMetadata(t.Context(), h.cfg().TableMetadataCollection)
	require.NoError(t, err)
	assert.Len(t, records(logs), 1)
}

func TestScrapeTableMetadataVersionReadFailureIsPartialErrorAndRetried(t *testing.T) {
	h := newMetadataHarness(t, nil, "app")
	c := h.factory.clients["app"]
	c.On("getServerVersionNum", mock.Anything).Return(0, errors.New("no version")).Once()

	_, err := h.scraper.scrapeTableMetadata(t.Context(), h.cfg().TableMetadataCollection)
	require.ErrorContains(t, err, "no version")
	require.ErrorContains(t, err, `"app"`)

	withVersion(c, 160000)
	expectTables(c, []tableMetadataRow{tableRow("a")}, nil)
	h.clock.Advance(retrySpacing)
	logs, err := h.scraper.scrapeTableMetadata(t.Context(), h.cfg().TableMetadataCollection)
	require.NoError(t, err)
	assert.Len(t, records(logs), 1)
}

func TestScrapeTableMetadataVersionCached(t *testing.T) {
	h := newMetadataHarness(t, nil, "app")
	c := h.factory.clients["app"]
	withVersion(c, 160000)
	expectTables(c, nil, nil)

	_, err := h.scraper.scrapeTableMetadata(t.Context(), h.cfg().TableMetadataCollection)
	require.NoError(t, err)
	h.clock.Advance(h.cfg().TableMetadataCollection.CollectionInterval)
	_, err = h.scraper.scrapeTableMetadata(t.Context(), h.cfg().TableMetadataCollection)
	require.NoError(t, err)
	c.AssertNumberOfCalls(t, "getServerVersionNum", 1)
	c.AssertNumberOfCalls(t, "getTableMetadata", 2)
}

func TestScrapeViewMetadataNotVersionGated(t *testing.T) {
	h := newMetadataHarness(t, nil, "app")
	c := h.factory.clients["app"]
	expectViews(c, 1001, []tableMetadataRow{viewRow("v")}, nil)

	_, err := h.scraper.scrapeViewMetadata(t.Context(), h.cfg().ViewMetadataCollection)
	require.NoError(t, err)
	c.AssertNotCalled(t, "getServerVersionNum", mock.Anything)
}

func TestDatabasesToScrapeDefaultExcludesManaged(t *testing.T) {
	h := newMetadataHarness(t, nil)
	h.factory.add("postgres").On("listDatabases").Return([]string{"alloydbadmin", "app", "azure_maintenance", "rdsadmin"}, nil)

	var errs errsMux
	got, ok := h.scraper.databasesToScrape(t.Context(), &errs)
	require.True(t, ok)
	assert.Equal(t, []string{"app"}, got)
}

func TestDatabasesToScrapeExplicitListWins(t *testing.T) {
	h := newMetadataHarness(t, nil, "rdsadmin")

	var errs errsMux
	got, ok := h.scraper.databasesToScrape(t.Context(), &errs)
	require.True(t, ok)
	assert.Equal(t, []string{"rdsadmin"}, got)
}

// A user-set exclude_databases replaces the managed-service defaults.
func TestDatabasesToScrapeUserExcludeReplacesDefaults(t *testing.T) {
	h := newMetadataHarness(t, func(c *Config) { c.ExcludeDatabases = []string{"skipme"} })
	h.factory.add("postgres").On("listDatabases").Return([]string{"app", "rdsadmin", "skipme"}, nil)

	var errs errsMux
	got, ok := h.scraper.databasesToScrape(t.Context(), &errs)
	require.True(t, ok)
	assert.Equal(t, []string{"app", "rdsadmin"}, got)
}

func TestDatabasesToScrapeListErrorIsReported(t *testing.T) {
	h := newMetadataHarness(t, nil)
	h.factory.add("postgres").On("listDatabases").Return([]string(nil), errors.New("denied"))

	var errs errsMux
	got, ok := h.scraper.databasesToScrape(t.Context(), &errs)
	assert.False(t, ok)
	assert.Empty(t, got)
	require.ErrorContains(t, errs.combine(), "denied")
}

func TestScrapeTableMetadataGatedByInterval(t *testing.T) {
	h := newMetadataHarness(t, nil, "app")
	c := h.factory.clients["app"]
	withVersion(c, 160000)
	expectTables(c, []tableMetadataRow{tableRow("a")}, nil)

	_, err := h.scraper.scrapeTableMetadata(t.Context(), h.cfg().TableMetadataCollection)
	require.NoError(t, err)
	h.clock.Advance(h.cfg().TableMetadataCollection.CollectionInterval - time.Second)
	logs, err := h.scraper.scrapeTableMetadata(t.Context(), h.cfg().TableMetadataCollection)
	require.NoError(t, err)
	assert.Empty(t, records(logs))
	c.AssertNumberOfCalls(t, "getTableMetadata", 1)
}

func TestScrapeTableMetadataRunsAgainAfterInterval(t *testing.T) {
	h := newMetadataHarness(t, nil, "app")
	c := h.factory.clients["app"]
	withVersion(c, 160000)
	expectTables(c, []tableMetadataRow{tableRow("a")}, nil)

	_, err := h.scraper.scrapeTableMetadata(t.Context(), h.cfg().TableMetadataCollection)
	require.NoError(t, err)
	h.clock.Advance(h.cfg().TableMetadataCollection.CollectionInterval)
	logs, err := h.scraper.scrapeTableMetadata(t.Context(), h.cfg().TableMetadataCollection)
	require.NoError(t, err)
	assert.Len(t, records(logs), 1)
	c.AssertNumberOfCalls(t, "getTableMetadata", 2)
}

func TestScrapeTableMetadataFailedRunRetriedNextTick(t *testing.T) {
	h := newMetadataHarness(t, nil, "app")
	c := h.factory.clients["app"]
	withVersion(c, 160000)
	expectTables(c, nil, errors.New("boom")).Once()

	_, err := h.scraper.scrapeTableMetadata(t.Context(), h.cfg().TableMetadataCollection)
	require.Error(t, err)

	expectTables(c, []tableMetadataRow{tableRow("a")}, nil)
	h.clock.Advance(retrySpacing)
	logs, err := h.scraper.scrapeTableMetadata(t.Context(), h.cfg().TableMetadataCollection)
	require.NoError(t, err)
	assert.Len(t, records(logs), 1)
}

func TestScrapeTableMetadataRetryOnlyFailedDatabase(t *testing.T) {
	h := newMetadataHarness(t, nil, "a", "b")
	ca, cb := h.factory.clients["a"], h.factory.clients["b"]
	withVersion(ca, 160000)
	withVersion(cb, 160000)
	expectTables(ca, []tableMetadataRow{tableRow("t")}, nil)
	expectTables(cb, nil, errors.New("boom")).Once()

	logs, err := h.scraper.scrapeTableMetadata(t.Context(), h.cfg().TableMetadataCollection)
	require.Error(t, err)
	assert.Len(t, records(logs), 1)

	expectTables(cb, []tableMetadataRow{tableRow("t")}, nil)
	h.clock.Advance(retrySpacing)
	logs, err = h.scraper.scrapeTableMetadata(t.Context(), h.cfg().TableMetadataCollection)
	require.NoError(t, err)
	// Only the failed database is queried and emitted again.
	assert.Len(t, records(logs), 1)
	ca.AssertNumberOfCalls(t, "getTableMetadata", 1)
	cb.AssertNumberOfCalls(t, "getTableMetadata", 2)
}

func TestScrapeViewMetadataGatedByInterval(t *testing.T) {
	h := newMetadataHarness(t, nil, "app")
	c := h.factory.clients["app"]
	expectViews(c, 1001, []tableMetadataRow{viewRow("v")}, nil)

	_, err := h.scraper.scrapeViewMetadata(t.Context(), h.cfg().ViewMetadataCollection)
	require.NoError(t, err)
	h.clock.Advance(time.Minute)
	logs, err := h.scraper.scrapeViewMetadata(t.Context(), h.cfg().ViewMetadataCollection)
	require.NoError(t, err)
	assert.Empty(t, records(logs))
	c.AssertNumberOfCalls(t, "getViewMetadata", 1)
}

func TestScrapeViewMetadataFailedRunRetriedNextTick(t *testing.T) {
	h := newMetadataHarness(t, nil, "app")
	c := h.factory.clients["app"]
	expectViews(c, 1001, nil, errors.New("boom")).Once()

	_, err := h.scraper.scrapeViewMetadata(t.Context(), h.cfg().ViewMetadataCollection)
	require.Error(t, err)

	expectViews(c, 1001, []tableMetadataRow{viewRow("v")}, nil)
	h.clock.Advance(retrySpacing)
	logs, err := h.scraper.scrapeViewMetadata(t.Context(), h.cfg().ViewMetadataCollection)
	require.NoError(t, err)
	assert.Len(t, records(logs), 1)
}

func TestListFailureIsRetriedNextTick(t *testing.T) {
	h := newMetadataHarness(t, nil)
	h.factory.getErr["postgres"] = errors.New("down")

	_, err := h.scraper.scrapeViewMetadata(t.Context(), h.cfg().ViewMetadataCollection)
	require.ErrorContains(t, err, "down")

	delete(h.factory.getErr, "postgres")
	h.factory.add("postgres").On("listDatabases").Return([]string{"app"}, nil)
	expectViews(h.factory.add("app"), 1001, []tableMetadataRow{viewRow("v")}, nil)
	h.clock.Advance(time.Second)
	logs, err := h.scraper.scrapeViewMetadata(t.Context(), h.cfg().ViewMetadataCollection)
	require.NoError(t, err)
	assert.Len(t, records(logs), 1)
}

func TestTableAndViewGatesAreIndependent(t *testing.T) {
	h := newMetadataHarness(t, nil, "app")
	c := h.factory.clients["app"]
	withVersion(c, 160000)
	expectTables(c, []tableMetadataRow{tableRow("a")}, nil)
	expectViews(c, 1001, []tableMetadataRow{viewRow("v")}, nil)

	_, err := h.scraper.scrapeTableMetadata(t.Context(), h.cfg().TableMetadataCollection)
	require.NoError(t, err)
	logs, err := h.scraper.scrapeViewMetadata(t.Context(), h.cfg().ViewMetadataCollection)
	require.NoError(t, err)
	assert.Len(t, records(logs), 1)
}

func TestMetadataLogMessagesDoNotSayTopQueries(t *testing.T) {
	h := newMetadataHarness(t, nil, "app")
	c := h.factory.clients["app"]
	withVersion(c, 160000)
	expectTables(c, tableRows(1), nil)

	for range 2 {
		_, err := h.scraper.scrapeTableMetadata(t.Context(), h.cfg().TableMetadataCollection)
		require.NoError(t, err)
	}
	for _, e := range h.logs.All() {
		assert.NotContains(t, e.Message, "top queries")
	}
}

func TestScrapeTableMetadataRepeatedFailureObeysRetrySpacing(t *testing.T) {
	h := newMetadataHarness(t, nil, "app")
	c := h.factory.clients["app"]
	withVersion(c, 160000)
	expectTables(c, nil, errors.New("boom"))
	scrape := func() error {
		_, err := h.scraper.scrapeTableMetadata(t.Context(), h.cfg().TableMetadataCollection)
		return err
	}

	require.Error(t, scrape())
	// Ticks inside the spacing do not query again.
	for range 3 {
		h.clock.Advance(10 * time.Second)
		require.NoError(t, scrape())
	}
	c.AssertNumberOfCalls(t, "getTableMetadata", 1)

	h.clock.Advance(retrySpacing)
	require.Error(t, scrape())
	c.AssertNumberOfCalls(t, "getTableMetadata", 2)
	// The failed retry restarts the spacing.
	h.clock.Advance(retrySpacing - time.Second)
	require.NoError(t, scrape())
	c.AssertNumberOfCalls(t, "getTableMetadata", 2)
}

func TestScrapeTableMetadataPermissionErrorIsNotRetried(t *testing.T) {
	h := newMetadataHarness(t, nil, "app")
	c := h.factory.clients["app"]
	withVersion(c, 160000)
	expectTables(c, nil, &pq.Error{Code: "42501"})

	_, err := h.scraper.scrapeTableMetadata(t.Context(), h.cfg().TableMetadataCollection)
	require.Error(t, err)
	h.clock.Advance(retrySpacing)
	_, err = h.scraper.scrapeTableMetadata(t.Context(), h.cfg().TableMetadataCollection)
	require.NoError(t, err)
	c.AssertNumberOfCalls(t, "getTableMetadata", 1)

	// The next full interval tries again.
	h.clock.Advance(h.cfg().TableMetadataCollection.CollectionInterval)
	_, err = h.scraper.scrapeTableMetadata(t.Context(), h.cfg().TableMetadataCollection)
	require.Error(t, err)
	c.AssertNumberOfCalls(t, "getTableMetadata", 2)
}

func TestScrapeViewMetadataPermissionErrorIsNotRetried(t *testing.T) {
	h := newMetadataHarness(t, nil, "app")
	c := h.factory.clients["app"]
	expectViews(c, 1001, nil, &pq.Error{Code: "42501"})

	_, err := h.scraper.scrapeViewMetadata(t.Context(), h.cfg().ViewMetadataCollection)
	require.Error(t, err)
	h.clock.Advance(retrySpacing)
	_, err = h.scraper.scrapeViewMetadata(t.Context(), h.cfg().ViewMetadataCollection)
	require.NoError(t, err)
	c.AssertNumberOfCalls(t, "getViewMetadata", 1)
}

func TestScrapeTableMetadataSuccessAfterRetryClearsState(t *testing.T) {
	h := newMetadataHarness(t, nil, "app")
	c := h.factory.clients["app"]
	withVersion(c, 160000)
	expectTables(c, nil, errors.New("boom")).Once()
	expectTables(c, []tableMetadataRow{tableRow("a")}, nil)

	_, err := h.scraper.scrapeTableMetadata(t.Context(), h.cfg().TableMetadataCollection)
	require.Error(t, err)
	h.clock.Advance(retrySpacing)
	logs, err := h.scraper.scrapeTableMetadata(t.Context(), h.cfg().TableMetadataCollection)
	require.NoError(t, err)
	assert.Len(t, records(logs), 1)

	// Nothing is pending and nothing already emitted is emitted again.
	h.clock.Advance(retrySpacing)
	logs, err = h.scraper.scrapeTableMetadata(t.Context(), h.cfg().TableMetadataCollection)
	require.NoError(t, err)
	assert.Empty(t, records(logs))
	c.AssertNumberOfCalls(t, "getTableMetadata", 2)
}

func TestScrapeTableMetadataQueryCancelledNamesQueryTimeout(t *testing.T) {
	h := newMetadataHarness(t, nil, "app")
	c := h.factory.clients["app"]
	withVersion(c, 160000)
	expectTables(c, nil, &pq.Error{Code: "57014", Message: "canceling statement due to statement timeout"})

	_, err := h.scraper.scrapeTableMetadata(t.Context(), h.cfg().TableMetadataCollection)
	require.ErrorContains(t, err, "query_timeout")
	require.ErrorContains(t, err, `"app"`)
}

func TestScrapeViewMetadataQueryCancelledNamesQueryTimeout(t *testing.T) {
	h := newMetadataHarness(t, nil, "app")
	expectViews(h.factory.clients["app"], 1001, nil, &pq.Error{Code: "57014"})

	_, err := h.scraper.scrapeViewMetadata(t.Context(), h.cfg().ViewMetadataCollection)
	require.ErrorContains(t, err, "query_timeout")
	require.ErrorContains(t, err, `view metadata for database "app"`)
}

// An empty partitioned parent comes back with no columns or indexes and still counts against the cap.
func TestScrapeTableMetadataEmptyPartitionedParentCountsAgainstCap(t *testing.T) {
	h := newMetadataHarness(t, func(c *Config) { c.TableMetadataCollection.MaxTables = 2 }, "app")
	c := h.factory.clients["app"]
	withVersion(c, 160000)
	empty := tableMetadataRow{tableID: 5, schemaName: "public", tableName: "empty_parent", columns: "[]", indexes: "[]", foreignKeys: "[]"}
	c.On("getTableMetadata", mock.Anything, int64(3), int64(50), time.Minute).
		Return([]tableMetadataRow{empty, tableRow("a"), tableRow("b")}, nil)

	logs, err := h.scraper.scrapeTableMetadata(t.Context(), h.cfg().TableMetadataCollection)
	require.NoError(t, err)
	recs := records(logs)
	require.Len(t, recs, 2)
	name, _ := recs[0].Attributes().Get("db.collection.name")
	assert.Equal(t, "empty_parent", name.Str())
	assert.Len(t, h.warnings(), 1)
}

func TestScrapeTableMetadataVersionReadHasDeadline(t *testing.T) {
	h := newMetadataHarness(t, nil, "app")
	c := h.factory.clients["app"]
	c.On("getServerVersionNum", mock.MatchedBy(func(ctx context.Context) bool {
		_, ok := ctx.Deadline()
		return ok
	})).Return(160000, nil)
	expectTables(c, []tableMetadataRow{tableRow("a")}, nil)

	_, err := h.scraper.scrapeTableMetadata(t.Context(), h.cfg().TableMetadataCollection)
	require.NoError(t, err)
	c.AssertNumberOfCalls(t, "getServerVersionNum", 1)
}
