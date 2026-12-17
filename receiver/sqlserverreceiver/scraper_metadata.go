// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package sqlserverreceiver // import "github.com/open-telemetry/opentelemetry-collector-contrib/receiver/sqlserverreceiver"

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	mssql "github.com/microsoft/go-mssqldb"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/scraper/scrapererror"
	"go.uber.org/zap"

	"github.com/open-telemetry/opentelemetry-collector-contrib/internal/sqlquery"
)

const (
	// The metadata queries use STRING_AGG (SQL Server 2017) and FOR JSON (database
	// compatibility level 130).
	minMetadataMajorVersion = 14
	minMetadataCompatLevel  = 130

	metadataDBSystemName = "microsoft.sql_server"

	// Engine editions of Azure SQL Database and Azure SQL Managed Instance. They report
	// major version 12 while supporting the newer syntax, so only the compatibility
	// level decides there.
	engineEditionAzureSQLDatabase = 5
	engineEditionManagedInstance  = 8

	listMetadataTargetsQuery = `
SELECT
	CASE WHEN CAST(SERVERPROPERTY('EngineEdition') AS int) = 5 THEN DB_NAME() ELSE [name] END AS database_name,
	[compatibility_level] AS compatibility_level,
	CAST(SERVERPROPERTY('ProductMajorVersion') AS int) AS major_version,
	CAST(SERVERPROPERTY('EngineEdition') AS int) AS engine_edition
FROM sys.databases WITH (NOLOCK)
WHERE ((CAST(SERVERPROPERTY('EngineEdition') AS int) = 5 AND [database_id] = DB_ID())
	OR (CAST(SERVERPROPERTY('EngineEdition') AS int) <> 5 AND [state] = 0 AND [database_id] > 4)){database_filter AND [name]}
ORDER BY [name];`

	currentDatabaseQuery = `SELECT DB_NAME() AS database_name;`

	// Failed databases are retried at the next tick, but not more often than this.
	maxMetadataRetryGap = time.Minute
	// Restoring the connection runs even when the scrape was cancelled.
	metadataRestoreTimeout = 10 * time.Second

	viewDefinitionProbeQuery = `SELECT CAST(HAS_PERMS_BY_NAME(DB_NAME(), 'DATABASE', 'VIEW DEFINITION') AS int) AS has_view_definition;`
)

// metadataTarget is a database the metadata events may be collected from, with the
// facts the version gate needs. Zero means the value could not be read.
type metadataTarget struct {
	name          string
	compatLevel   int
	majorVersion  int
	engineEdition int
}

// metadataSkipReason returns why the metadata queries cannot run against the database,
// or an empty string when they can.
func metadataSkipReason(t metadataTarget) string {
	azure := t.engineEdition == engineEditionAzureSQLDatabase || t.engineEdition == engineEditionManagedInstance
	if t.compatLevel == 0 || (!azure && t.majorVersion == 0) {
		return "could not determine the SQL Server version or compatibility level"
	}
	if !azure && t.majorVersion < minMetadataMajorVersion {
		return fmt.Sprintf("SQL Server 2017 or later is required, found major version %d", t.majorVersion)
	}
	if t.compatLevel < minMetadataCompatLevel {
		return fmt.Sprintf("database compatibility level %d is below %d", t.compatLevel, minMetadataCompatLevel)
	}
	return ""
}

// listMetadataTargets lists the databases to collect from: every accessible user
// database, or the single connected database on Azure SQL Database. It honors the
// databases and exclude_databases settings and returns them ordered by name.
func (s *sqlServerScraperHelper) listMetadataTargets(ctx context.Context) ([]metadataTarget, error) {
	client := s.clientProviderFunc(sqlquery.DbWrapper{Db: s.db}, s.databaseFilter.apply(listMetadataTargetsQuery), s.logger, s.telemetry)
	rows, err := client.QueryRows(ctx, s.databaseFilter.args()...)
	if err != nil && !errors.Is(err, sqlquery.ErrNullValueWarning) {
		return nil, fmt.Errorf("failed to list databases for metadata collection: %w", err)
	}
	targets := make([]metadataTarget, 0, len(rows))
	for _, row := range rows {
		targets = append(targets, metadataTarget{
			name:          row["database_name"],
			compatLevel:   atoiOrZero(row["compatibility_level"]),
			majorVersion:  atoiOrZero(row["major_version"]),
			engineEdition: atoiOrZero(row["engine_edition"]),
		})
	}
	return targets, nil
}

func atoiOrZero(v string) int {
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0
	}
	return n
}

// metadataSession is a connection pinned to one database's metadata queries, so that the
// database switch and lock timeout set for them cannot reach another user of the pool.
type metadataSession struct {
	db sqlquery.Db
	// release returns the connection to the pool, or closes it when discard is set.
	release func(discard bool)
}

func (s *sqlServerScraperHelper) newSession(ctx context.Context) (metadataSession, error) {
	if s.openSession != nil {
		return s.openSession(ctx)
	}
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return metadataSession{}, err
	}
	return metadataSession{
		db: sqlquery.ConnWrapper{Conn: conn},
		release: func(discard bool) {
			if discard {
				// Reporting the connection as bad makes database/sql close it instead of pooling it.
				_ = conn.Raw(func(any) error { return driver.ErrBadConn })
			}
			_ = conn.Close()
		},
	}, nil
}

// databaseSession runs the statements for one database on a pinned connection. It
// switches to the database and sets the lock timeout on open, and puts both back on close.
type databaseSession struct {
	s          *sqlServerScraperHelper
	session    metadataSession
	name       string
	timeout    time.Duration
	originalDB string
	// broken is set when a statement failed, as the session state is then unknown.
	broken bool
}

func (s *sqlServerScraperHelper) usesDatabaseSwitch() bool {
	return s.dbEdition != "azure_sql_database"
}

func quoteDatabase(name string) string {
	return "[" + strings.ReplaceAll(name, "]", "]]") + "]"
}

// openDatabase pins a connection, switches it to the named database and sets the lock
// timeout to timeout. USE is skipped on Azure SQL Database, where a connection is scoped
// to one database.
func (s *sqlServerScraperHelper) openDatabase(ctx context.Context, name string, timeout time.Duration) (*databaseSession, error) {
	session, err := s.newSession(ctx)
	if err != nil {
		return nil, fmt.Errorf("database %q: failed to get a connection: %w", name, err)
	}
	d := &databaseSession{s: s, session: session, name: name, timeout: timeout}

	setup := "SET LOCK_TIMEOUT " + strconv.FormatInt(max(timeout.Milliseconds(), 1), 10) + ";"
	if s.usesDatabaseSwitch() {
		rows, queryErr := d.run(ctx, currentDatabaseQuery)
		if queryErr != nil {
			d.close(ctx)
			return nil, queryErr
		}
		if len(rows) > 0 {
			d.originalDB = rows[0]["database_name"]
		}
		setup = "USE " + quoteDatabase(name) + "; " + setup
	}
	if _, err := d.run(ctx, setup); err != nil {
		d.close(ctx)
		return nil, err
	}
	return d, nil
}

// run executes one statement with its own timeout. A shorter deadline on ctx still wins.
func (d *databaseSession) run(ctx context.Context, query string, args ...any) ([]sqlquery.StringMap, error) {
	ctx, cancel := context.WithTimeout(ctx, d.timeout)
	defer cancel()
	client := d.s.clientProviderFunc(d.session.db, query, d.s.logger, d.s.telemetry)
	rows, err := client.QueryRows(ctx, args...)
	// The shared row reader does not report a deadline that passes while rows are being read,
	// so a cut-off result would look complete. Treat it as the failure it is.
	if ctxErr := ctx.Err(); ctxErr != nil && (err == nil || errors.Is(err, sqlquery.ErrNullValueWarning)) {
		err = ctxErr
	}
	if err != nil && !errors.Is(err, sqlquery.ErrNullValueWarning) {
		d.broken = true
		return nil, fmt.Errorf("database %q: %w", d.name, classifyMetadataError(err, d.timeout))
	}
	return rows, nil
}

// close restores the connection's database and lock timeout and returns it to the pool.
// A connection whose state is unknown or could not be restored is closed instead.
func (d *databaseSession) close(ctx context.Context) {
	discard := d.broken
	if !discard {
		restore := "SET LOCK_TIMEOUT -1;"
		if d.s.usesDatabaseSwitch() {
			if d.originalDB == "" {
				discard = true
			}
			restore = "USE " + quoteDatabase(d.originalDB) + "; " + restore
		}
		if !discard {
			restoreCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), metadataRestoreTimeout)
			_, err := d.s.clientProviderFunc(d.session.db, restore, d.s.logger, d.s.telemetry).QueryRows(restoreCtx)
			cancel()
			if err != nil && !errors.Is(err, sqlquery.ErrNullValueWarning) {
				d.s.logger.Warn("Failed to restore the connection after metadata collection, closing it",
					zap.String("database", d.name), zap.Error(err))
				discard = true
			}
		}
	}
	d.session.release(discard)
}

// classifyMetadataError adds the likely cause to timeouts and permission failures.
func classifyMetadataError(err error, timeout time.Duration) error {
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("query did not finish within %s: %w", timeout, err)
	}
	if sqlErr, ok := errors.AsType[mssql.Error](err); ok {
		switch sqlErr.Number {
		case 1222:
			return fmt.Errorf("query did not finish within %s: %w", timeout, err)
		case 229, 230, 262, 297, 300, 916, 4060:
			return fmt.Errorf("permission denied or database not accessible; the login needs CONNECT ANY DATABASE, "+
				"and VIEW ANY DEFINITION (or VIEW DEFINITION in the database): %w", err)
		}
	}
	return err
}

// isPermissionError reports errors that retrying cannot fix until the grants change.
func isPermissionError(err error) bool {
	if sqlErr, ok := errors.AsType[mssql.Error](err); ok {
		switch sqlErr.Number {
		case 229, 230, 262, 297, 300, 916, 4060:
			return true
		}
	}
	return false
}

// trimToCap drops the row fetched beyond the cap and reports whether there was one.
func trimToCap(rows []sqlquery.StringMap, maxRows uint) ([]sqlquery.StringMap, bool) {
	if uint(len(rows)) <= maxRows {
		return rows, false
	}
	return rows[:maxRows], true
}

// metadataRun decides whether a metadata scrape runs now. A full run is due once the
// interval has elapsed; between full runs only databases that failed are retried.
func (s *sqlServerScraperHelper) metadataRun(interval time.Duration) (full, run bool) {
	if s.now().Sub(s.lastExecutionTimestamp) >= interval {
		return true, true
	}
	pending := s.retryAllDatabases || len(s.retryDatabases) > 0
	return false, pending && !s.now().Before(s.retryNotBefore)
}

func metadataError(errs []error) error {
	if len(errs) == 0 {
		return nil
	}
	return scrapererror.NewPartialScrapeError(errors.Join(errs...), len(errs))
}

// metadataQuery describes one kind of metadata collection.
type metadataQuery struct {
	kind      string // "table" or "view"
	limitName string // config key of the cap
	limitArg  string // query parameter of the cap
	limit     uint
	timeout   time.Duration
	interval  time.Duration
}

type databaseRows struct {
	database string
	rows     []sqlquery.StringMap
}

// collectMetadata queries every eligible database. On a full run that is all targets;
// otherwise only the databases that failed last time. A database that failed for a reason
// a retry could fix is queried again at the next tick, at most once per
// min(collection interval, one minute); databases that were collected are not queried
// again until the next full run. The returned error is set only when the databases could
// not be listed.
func (s *sqlServerScraperHelper) collectMetadata(ctx context.Context, q metadataQuery, full bool) ([]databaseRows, []error, error) {
	retryGap := min(q.interval, maxMetadataRetryGap)
	targets, err := s.listMetadataTargets(ctx)
	if err != nil {
		if full {
			s.retryAllDatabases = true
			s.retryDatabases = nil
		}
		s.retryNotBefore = s.now().Add(retryGap)
		return nil, nil, err
	}
	if !full && !s.retryAllDatabases {
		targets = slices.DeleteFunc(targets, func(t metadataTarget) bool {
			_, retry := s.retryDatabases[t.name]
			return !retry
		})
	}
	s.retryAllDatabases = false
	failed := map[string]struct{}{}
	defer func() {
		s.retryDatabases = failed
		if len(failed) > 0 {
			s.retryNotBefore = s.now().Add(retryGap)
		}
	}()

	var results []databaseRows
	var errs []error
	for i, target := range targets {
		if ctxErr := ctx.Err(); ctxErr != nil {
			errs = append(errs, fmt.Errorf("%s metadata collection stopped: %w", q.kind, ctxErr))
			for _, rest := range targets[i:] {
				failed[rest.name] = struct{}{}
			}
			break
		}
		if reason := metadataSkipReason(target); reason != "" {
			errs = append(errs, fmt.Errorf("database %q: skipped: %s", target.name, reason))
			continue
		}

		rows, dbErrs := s.collectDatabase(ctx, target.name, q)
		for _, dbErr := range dbErrs {
			errs = append(errs, dbErr)
			if !isPermissionError(dbErr) {
				failed[target.name] = struct{}{}
			}
		}
		if len(rows) > 0 {
			results = append(results, databaseRows{database: target.name, rows: rows})
		}
	}
	return results, errs, nil
}

// collectDatabase runs the query for one database on its own pinned connection and, when
// it returns nothing, the permission probe on the same connection.
func (s *sqlServerScraperHelper) collectDatabase(ctx context.Context, name string, q metadataQuery) ([]sqlquery.StringMap, []error) {
	session, err := s.openDatabase(ctx, name, q.timeout)
	if err != nil {
		return nil, []error{err}
	}
	defer session.close(ctx)

	rows, err := session.run(ctx, s.sqlQuery, sql.Named(q.limitArg, q.limit))
	if err != nil {
		return nil, []error{err}
	}
	rows, truncated := trimToCap(rows, q.limit)
	if truncated {
		s.logger.Warn(q.kind+" metadata truncated at the configured limit",
			zap.String("database", name), zap.Uint(q.limitName, q.limit))
	}
	if len(rows) == 0 {
		// Without VIEW DEFINITION the catalog views return no rows instead of an error.
		probe, probeErr := session.run(ctx, viewDefinitionProbeQuery)
		if probeErr != nil {
			return nil, []error{probeErr}
		}
		if len(probe) > 0 && probe[0]["has_view_definition"] == "0" {
			s.logger.Warn("No "+q.kind+"s found and the login lacks VIEW DEFINITION; grant VIEW ANY DEFINITION or VIEW DEFINITION on the database",
				zap.String("database", name))
		}
	}
	return rows, nil
}

// recordTableMetadata collects db.server.table_metadata: the columns, indexes, foreign
// keys and partition count of each table, refreshed on its own slower interval.
func (s *sqlServerScraperHelper) recordTableMetadata(ctx context.Context, full bool) (pcommon.Resource, error) {
	const (
		colDatabaseName    = "database_name"
		colSchemaName      = "schema_name"
		colSchemaOwner     = "owner_name"
		colTableID         = "table_id"
		colTableName       = "table_name"
		colPartitionCnt    = "partition_count"
		colColumnsJSON     = "columns_json"
		colIndexesJSON     = "indexes_json"
		colForeignKeysJSON = "foreign_keys_json"
	)

	now := s.now()
	if full {
		s.lastExecutionTimestamp = now
	}
	cfg := s.config.TableMetadataCollection
	results, errs, err := s.collectMetadata(ctx, metadataQuery{
		kind: "table", limitName: "max_tables", limitArg: "maxTables", limit: cfg.MaxTables, timeout: cfg.QueryTimeout, interval: cfg.CollectionInterval,
	}, full)
	if err != nil {
		return pcommon.NewResource(), err
	}

	timestamp := pcommon.NewTimestampFromTime(now)
	var resources pcommon.Resource
	var resourcesAdded bool
	for _, result := range results {
		for _, row := range result.rows {
			table := fmt.Sprintf("%s.%s.%s", result.database, row[colSchemaName], row[colTableName])
			parseErr := func() error {
				for _, col := range []string{colTableID, colPartitionCnt} {
					if _, e := retrieveInt(row, col); e != nil {
						return fmt.Errorf("failed to parse %s for table %s: %w", col, table, e)
					}
				}
				return nil
			}()
			if parseErr != nil {
				errs = append(errs, parseErr)
				continue
			}
			tableID, _ := retrieveInt(row, colTableID)
			partitionCount, _ := retrieveInt(row, colPartitionCnt)

			columns, parseErr := parseTableMetadataColumns(row[colColumnsJSON])
			if parseErr != nil {
				errs = append(errs, fmt.Errorf("failed to parse %s for table %s: %w", colColumnsJSON, table, parseErr))
				continue
			}
			indexes, parseErr := parseTableMetadataIndexes(row[colIndexesJSON])
			if parseErr != nil {
				errs = append(errs, fmt.Errorf("failed to parse %s for table %s: %w", colIndexesJSON, table, parseErr))
				continue
			}
			foreignKeys, parseErr := parseTableMetadataForeignKeys(row[colForeignKeysJSON])
			if parseErr != nil {
				errs = append(errs, fmt.Errorf("failed to parse %s for table %s: %w", colForeignKeysJSON, table, parseErr))
				continue
			}

			if !resourcesAdded {
				resources = s.setupResourceBuilder(s.lb.NewResourceBuilder(), row).Emit()
				resourcesAdded = true
			}
			s.lb.RecordDbServerTableMetadataEvent(
				ctx,
				timestamp,
				row[colDatabaseName],
				metadataDBSystemName,
				tableID.(int64),
				row[colTableName],
				row[colSchemaName],
				row[colSchemaOwner],
				columns,
				foreignKeys,
				indexes,
				partitionCount.(int64),
			)
		}
	}

	if !resourcesAdded {
		resources = pcommon.NewResource()
	}
	return resources, metadataError(errs)
}

// recordViewMetadata collects db.server.view_metadata: the columns and SQL definition
// of each view, refreshed on its own slower interval.
func (s *sqlServerScraperHelper) recordViewMetadata(ctx context.Context, full bool) (pcommon.Resource, error) {
	const (
		colDatabaseName = "database_name"
		colSchemaName   = "schema_name"
		colViewID       = "view_id"
		colViewName     = "view_name"
		colDefinition   = "definition"
		colColumnsJSON  = "columns_json"
		colCreateDate   = "create_date"
		colModifyDate   = "modify_date"
	)

	now := s.now()
	if full {
		s.lastExecutionTimestamp = now
	}
	cfg := s.config.ViewMetadataCollection
	results, errs, err := s.collectMetadata(ctx, metadataQuery{
		kind: "view", limitName: "max_views", limitArg: "maxViews", limit: cfg.MaxViews, timeout: cfg.QueryTimeout, interval: cfg.CollectionInterval,
	}, full)
	if err != nil {
		return pcommon.NewResource(), err
	}

	timestamp := pcommon.NewTimestampFromTime(now)
	var resources pcommon.Resource
	var resourcesAdded bool
	for _, result := range results {
		for _, row := range result.rows {
			view := fmt.Sprintf("%s.%s.%s", result.database, row[colSchemaName], row[colViewName])
			viewID, parseErr := retrieveInt(row, colViewID)
			if parseErr != nil {
				errs = append(errs, fmt.Errorf("failed to parse %s for view %s: %w", colViewID, view, parseErr))
				continue
			}
			columns, parseErr := parseTableMetadataColumns(row[colColumnsJSON])
			if parseErr != nil {
				errs = append(errs, fmt.Errorf("failed to parse %s for view %s: %w", colColumnsJSON, view, parseErr))
				continue
			}

			if !resourcesAdded {
				resources = s.setupResourceBuilder(s.lb.NewResourceBuilder(), row).Emit()
				resourcesAdded = true
			}
			s.lb.RecordDbServerViewMetadataEvent(
				ctx,
				timestamp,
				row[colDatabaseName],
				metadataDBSystemName,
				viewID.(int64),
				row[colViewName],
				row[colSchemaName],
				columns,
				row[colCreateDate],
				row[colDefinition],
				row[colModifyDate],
			)
		}
	}

	if !resourcesAdded {
		resources = pcommon.NewResource()
	}
	return resources, metadataError(errs)
}

// tableMetadataColumn mirrors one element of the columns_json array produced by the
// table/view metadata queries' FOR JSON PATH sub-selects.
type tableMetadataColumn struct {
	Name     string `json:"name"`
	DataType string `json:"data_type"`
	// The size keys are only emitted by the queries for the types they apply to, so a
	// missing key must stay missing rather than turn into 0.
	MaxLength *int32 `json:"max_length"`
	Precision *int32 `json:"precision"`
	Scale     *int32 `json:"scale"`
	Default   string `json:"default"`
	Nullable  bool   `json:"nullable"`
	// OrdinalPosition is only populated for view columns; omitted (empty) for table columns.
	OrdinalPosition string `json:"ordinal_position,omitempty"`
}

type tableMetadataIndex struct {
	Name               string `json:"name"`
	Type               int32  `json:"type"`
	IsUnique           bool   `json:"is_unique"`
	IsPrimaryKey       bool   `json:"is_primary_key"`
	IsUniqueConstraint bool   `json:"is_unique_constraint"`
	IsDisabled         bool   `json:"is_disabled"`
	FilterDefinition   string `json:"filter_definition"`
	KeyColumns         string `json:"key_columns"`
	IncludedColumns    string `json:"included_columns"`
}

type tableMetadataForeignKey struct {
	ForeignKeyName    string `json:"foreign_key_name"`
	ReferencingTable  string `json:"referencing_table"`
	ReferencingColumn string `json:"referencing_column"`
	ReferencedSchema  string `json:"referenced_schema"`
	ReferencedTable   string `json:"referenced_table"`
	ReferencedColumn  string `json:"referenced_column"`
	DeleteAction      string `json:"delete_action"`
	UpdateAction      string `json:"update_action"`
}

// parseTableMetadataColumns decodes a columns_json value from the table/view metadata
// queries. The source column is SQL NULL (and so absent from the row map) when FOR JSON
// PATH's sub-select returns no rows, which happens only for an object with zero columns —
// not expected in practice, but handled the same way as a genuinely empty array.
func parseTableMetadataColumns(raw string) ([]any, error) {
	if raw == "" {
		return []any{}, nil
	}
	var columns []tableMetadataColumn
	if err := json.Unmarshal([]byte(raw), &columns); err != nil {
		return nil, err
	}
	result := make([]any, 0, len(columns))
	for _, c := range columns {
		entry := map[string]any{
			"name":      c.Name,
			"data_type": c.DataType,
			"nullable":  c.Nullable,
		}
		if c.MaxLength != nil {
			entry["max_length"] = *c.MaxLength
		}
		if c.Precision != nil {
			entry["precision"] = *c.Precision
		}
		if c.Scale != nil {
			entry["scale"] = *c.Scale
		}
		if c.Default != "" {
			entry["default"] = c.Default
		}
		if c.OrdinalPosition != "" {
			entry["ordinal_position"] = c.OrdinalPosition
		}
		result = append(result, entry)
	}
	return result, nil
}

// parseTableMetadataIndexes decodes an indexes_json value. SQL NULL (table with no indexes,
// e.g. a heap with no constraints) is treated as an empty array, same as parseTableMetadataColumns.
func parseTableMetadataIndexes(raw string) ([]any, error) {
	if raw == "" {
		return []any{}, nil
	}
	var indexes []tableMetadataIndex
	if err := json.Unmarshal([]byte(raw), &indexes); err != nil {
		return nil, err
	}
	result := make([]any, 0, len(indexes))
	for _, idx := range indexes {
		result = append(result, map[string]any{
			"name":                 idx.Name,
			"type":                 idx.Type,
			"is_unique":            idx.IsUnique,
			"is_primary_key":       idx.IsPrimaryKey,
			"is_unique_constraint": idx.IsUniqueConstraint,
			"is_disabled":          idx.IsDisabled,
			"filter_definition":    idx.FilterDefinition,
			"key_columns":          idx.KeyColumns,
			"included_columns":     idx.IncludedColumns,
		})
	}
	return result, nil
}

// parseTableMetadataForeignKeys decodes a foreign_keys_json value. SQL NULL (a table with
// no foreign keys, the common case) is treated as an empty array.
func parseTableMetadataForeignKeys(raw string) ([]any, error) {
	if raw == "" {
		return []any{}, nil
	}
	var foreignKeys []tableMetadataForeignKey
	if err := json.Unmarshal([]byte(raw), &foreignKeys); err != nil {
		return nil, err
	}
	result := make([]any, 0, len(foreignKeys))
	for i := range foreignKeys {
		fk := &foreignKeys[i]
		result = append(result, map[string]any{
			"foreign_key_name":   fk.ForeignKeyName,
			"referencing_table":  fk.ReferencingTable,
			"referencing_column": fk.ReferencingColumn,
			"referenced_schema":  fk.ReferencedSchema,
			"referenced_table":   fk.ReferencedTable,
			"referenced_column":  fk.ReferencedColumn,
			"delete_action":      fk.DeleteAction,
			"update_action":      fk.UpdateAction,
		})
	}
	return result, nil
}
