// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package oracledbreceiver // import "github.com/open-telemetry/opentelemetry-collector-contrib/receiver/oracledbreceiver"

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/scraper/scrapererror"
	"go.uber.org/zap"

	"github.com/open-telemetry/opentelemetry-collector-contrib/receiver/oracledbreceiver/internal/metadata"
)

const (
	// metadataVersionFloor is the oldest Oracle major version table and view metadata supports.
	metadataVersionFloor = 19
	// metadataContainersSQL lists the containers a CDB-root connection can read: open,
	// unrestricted, and not the seed.
	metadataContainersSQL = "SELECT CON_ID, NAME FROM V$CONTAINERS WHERE CON_ID <> 2 " +
		"AND OPEN_MODE IN ('READ ONLY', 'READ WRITE') AND NVL(RESTRICTED, 'NO') = 'NO' ORDER BY CON_ID"
	metadataConIDPlaceholder = "/*CON_ID*/"
	cdbRootContainerID       = 1
	containersView           = "V$CONTAINERS"

	tableMetadataKind = "table"
	viewMetadataKind  = "view"
)

// metadataContainer is one database the metadata queries run against. On a CDB root the id
// selects the pluggable database; otherwise the connection is already a single database.
type metadataContainer struct {
	id   int64
	name string
}

// metadataViewList returns the sorted dictionary views read by the table and view queries,
// with the DBA_ or CDB_ prefix applied.
func metadataViewList(prefix string, tables, views bool) []string {
	var names []string
	if tables {
		names = append(names, "CONS_COLUMNS", "CONSTRAINTS", "IND_COLUMNS", "INDEXES", "MVIEWS",
			"PART_KEY_COLUMNS", "PART_TABLES", "TAB_COLUMNS", "TABLES", "USERS")
	}
	if views {
		names = append(names, "TAB_COLUMNS", "USERS", "VIEWS")
	}
	slices.Sort(names)
	names = slices.Compact(names)
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = prefix + n
	}
	return out
}

// metadataSQL fills in the container id. The id comes from the container listing and is
// parsed as an integer, never taken from user text.
func metadataSQL(tmpl string, c metadataContainer) string {
	return strings.ReplaceAll(tmpl, metadataConIDPlaceholder, strconv.FormatInt(c.id, 10))
}

// trimToCap drops the extra row fetched to detect truncation.
func trimToCap(rows []metricRow, limit uint) ([]metricRow, bool) {
	if uint(len(rows)) > limit {
		return rows[:limit], true
	}
	return rows, false
}

// metadataLimit clamps the configured cap so that cap+1 fits the bind.
func metadataLimit(configured uint) uint {
	return min(configured, uint(math.MaxInt32))
}

// probeMetadataViews returns the views that cannot be read, sorted.
func (s *oracleScraper) probeMetadataViews(ctx context.Context, views []string) []string {
	var missing []string
	for _, view := range views {
		probeCtx, cancel := context.WithTimeout(ctx, containerGrantsProbeTimeout)
		_, err := s.clientProviderFunc(s.db, "SELECT 1 FROM "+view+" WHERE ROWNUM = 1", s.logger).metricRows(probeCtx)
		cancel()
		if err != nil {
			s.logger.Debug("oracledbreceiver: dictionary view not readable", zap.String("view", view), zap.Error(err))
			missing = append(missing, view)
		}
	}
	slices.Sort(missing)
	return missing
}

// configureMetadataViews decides, once at start, whether the CDB_* queries can be used.
// Every view the queries read is probed, so a partial grant is caught here and not as a
// failure on every scrape.
func (s *oracleScraper) configureMetadataViews(ctx context.Context) {
	tables := s.logsBuilderConfig.Events.DbServerTableMetadata.Enabled
	views := s.logsBuilderConfig.Events.DbServerViewMetadata.Enabled
	s.useCDBTableMetadataViews = false
	if (!tables && !views) || !s.instanceInfo.isCDB || s.instanceInfo.connectedToPDB {
		return
	}
	probe := append(metadataViewList("CDB_", tables, views), containersView)
	missing := s.probeMetadataViews(ctx, probe)
	if ctx.Err() != nil {
		return
	}
	if len(missing) > 0 {
		s.logger.Warn("oracledbreceiver: CDB_* views for table and view metadata are not readable; using DBA_* views, which only cover the root container. See the receiver README 'CDB-root connections' section.",
			zap.Strings("missing_views", missing))
		return
	}
	s.useCDBTableMetadataViews = true
	s.logger.Debug("oracledbreceiver: using container-qualified dictionary views for table and view metadata")
}

func metadataRows(ctx context.Context, timeout time.Duration, client dbClient, args ...any) ([]metricRow, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return client.metricRows(ctx, args...)
}

// singleContainerName names the database when the connection is not a CDB root.
func (s *oracleScraper) singleContainerName() string {
	if s.instanceInfo.pdbName != "" {
		return s.instanceInfo.pdbName
	}
	return s.instanceName
}

func (s *oracleScraper) listMetadataContainers(ctx context.Context, timeout time.Duration) ([]metadataContainer, error) {
	if !s.useCDBTableMetadataViews {
		return []metadataContainer{{name: s.singleContainerName()}}, nil
	}
	rows, err := metadataRows(ctx, timeout, s.clientProviderFunc(s.db, metadataContainersSQL, s.logger))
	if err != nil {
		return nil, err
	}
	out := make([]metadataContainer, 0, len(rows))
	for _, row := range rows {
		id, parseErr := strconv.ParseInt(row["CON_ID"], 10, 64)
		if parseErr != nil {
			return nil, fmt.Errorf("failed to parse CON_ID %q: %w", row["CON_ID"], parseErr)
		}
		out = append(out, metadataContainer{id: id, name: row["NAME"]})
	}
	return out, nil
}

func (s *oracleScraper) metadataVersionSupported(kind string) bool {
	major := majorVersion(s.instanceInfo.dbVersion)
	if major != -1 && major < metadataVersionFloor {
		s.logger.Warn("oracledbreceiver: "+kind+" metadata is not collected on this Oracle version",
			zap.String("version", s.instanceInfo.dbVersion), zap.Int("minimum_major_version", metadataVersionFloor))
		return false
	}
	return true
}

// grantProbe is the outcome of probing the views one query reads.
type grantProbe struct {
	at      time.Time
	missing []string
}

// missingViews probes the views of one event and remembers the answer for ttl, so a broken
// grant does not cost a full round of probes on every failing container or tick.
func (s *oracleScraper) missingViews(ctx context.Context, key string, views []string, ttl time.Duration) []string {
	if cached, ok := s.grantProbes[key]; ok && s.now().Sub(cached.at) < ttl {
		return cached.missing
	}
	missing := s.probeMetadataViews(ctx, views)
	if ctx.Err() != nil {
		return nil
	}
	if s.grantProbes == nil {
		s.grantProbes = map[string]grantProbe{}
	}
	s.grantProbes[key] = grantProbe{at: s.now(), missing: missing}
	return missing
}

// metadataQueryError names the container, and the missing views when the failure is a
// missing grant.
func (s *oracleScraper) metadataQueryError(ctx context.Context, kind string, c metadataContainer, err error, ttl time.Duration) error {
	if isMissingGrant(err) && ctx.Err() == nil {
		prefix := "DBA_"
		if s.useCDBTableMetadataViews {
			prefix = "CDB_"
		}
		views := metadataViewList(prefix, kind == tableMetadataKind, kind == viewMetadataKind)
		// The DBA_* queries also read V$CONTAINERS for the database name.
		if prefix == "DBA_" {
			views = append(views, containersView)
		}
		if missing := s.missingViews(ctx, kind+prefix, views, ttl); len(missing) > 0 {
			return missingGrantError(kind, c.name, missing, err)
		}
	}
	return wrapMetadataError(kind, c.name, err)
}

// forEachMetadataContainer runs one query per container, so the cap, the timeout and any
// failure are scoped to that container. Only failed containers are retried before the next
// full run. run returns per-row problems separately from a query failure: they are reported
// but not retried, since the same rows would fail again.
func (s *oracleScraper) forEachMetadataContainer(
	ctx context.Context, kind string, timeout time.Duration, gate *metadataGate,
	run func(ctx context.Context, c metadataContainer) (rowErrs []error, err error),
) error {
	full, retry := gate.plan()
	if !full && len(retry) == 0 {
		s.logger.Debug("Skipping the collection of " + kind + " metadata because collection interval has not yet elapsed.")
		return nil
	}
	if !s.metadataVersionSupported(kind) {
		gate.fullRunStarted()
		return nil
	}
	containers, err := s.listMetadataContainers(ctx, timeout)
	if err != nil {
		if full {
			gate.listingFailed()
		}
		for _, name := range retry {
			gate.failed(name)
		}
		return scrapererror.NewPartialScrapeError(wrapMetadataError(kind, "container list", err), 1)
	}
	if full {
		gate.fullRunStarted()
		s.warnRootOnly(containers)
	} else {
		containers = slices.DeleteFunc(containers, func(c metadataContainer) bool { return !slices.Contains(retry, c.name) })
		for _, name := range retry {
			if !slices.ContainsFunc(containers, func(c metadataContainer) bool { return c.name == name }) {
				s.logger.Debug("oracledbreceiver: dropping "+kind+" metadata retry for a container that is no longer listed",
					zap.String("container", name))
				gate.succeeded(name)
			}
		}
	}

	var errs []error
	for i, c := range containers {
		if ctxErr := ctx.Err(); ctxErr != nil {
			for _, rest := range containers[i:] {
				gate.failed(rest.name)
			}
			errs = append(errs, wrapMetadataError(kind, c.name, ctxErr))
			break
		}
		rowErrs, runErr := run(ctx, c)
		if runErr != nil {
			// A missing grant is not fixed by asking again; it waits for the next full run.
			if isMissingGrant(runErr) {
				gate.failedPermanently(c.name)
			} else {
				gate.failed(c.name)
			}
			errs = append(errs, s.metadataQueryError(ctx, kind, c, runErr, gate.interval))
			continue
		}
		gate.succeeded(c.name)
		for _, rowErr := range rowErrs {
			errs = append(errs, wrapMetadataError(kind, c.name, rowErr))
		}
	}
	if len(errs) == 0 {
		return nil
	}
	return scrapererror.NewPartialScrapeError(errors.Join(errs...), len(errs))
}

// warnRootOnly warns, once per receiver run, when a CDB root lists no pluggable database. The
// user is then most likely missing CONTAINER_DATA, so every pluggable database is hidden.
func (s *oracleScraper) warnRootOnly(containers []metadataContainer) {
	if !s.useCDBTableMetadataViews || s.warnedRootOnly || len(containers) != 1 || containers[0].id != cdbRootContainerID {
		return
	}
	s.warnedRootOnly = true
	s.logger.Warn("oracledbreceiver: only CDB$ROOT is visible on this CDB root, so no pluggable database is collected. " +
		"The user probably needs ALTER USER ... SET CONTAINER_DATA=ALL CONTAINER=CURRENT; see the receiver README 'CDB-root connections' section.")
}

func (s *oracleScraper) warnTruncated(kind string, c metadataContainer, limit uint) {
	s.logger.Warn("oracledbreceiver: "+kind+" metadata truncated to the configured cap",
		zap.String("container", c.name), zap.Uint("cap", limit))
}

// collectTableMetadata collects db.server.table_metadata: a structural inventory of
// the tables of each container, capped per container.
func (s *oracleScraper) collectTableMetadata(ctx context.Context, logs plog.Logs, collectionTime time.Time) error {
	const (
		schemaNameCol         = "SCHEMA_NAME"
		tableNameCol          = "TABLE_NAME"
		dbNamespaceCol        = "DB_NAMESPACE"
		columnsCol            = "COLUMNS_JSON"
		indexesCol            = "INDEXES_JSON"
		foreignKeysCol        = "FOREIGN_KEYS_JSON"
		partitionsCol         = "PARTITIONS_JSON"
		isMaterializedViewCol = "IS_MATERIALIZED_VIEW"
	)

	timeout := s.tableMetadataCfg.QueryTimeout
	limit := metadataLimit(s.tableMetadataCfg.MaxTables)
	timestamp := pcommon.NewTimestampFromTime(collectionTime)
	rb := s.setupResourceBuilder(s.lb.NewResourceBuilder())
	recorded := 0

	err := s.forEachMetadataContainer(ctx, tableMetadataKind, timeout, s.tableGate,
		func(ctx context.Context, c metadataContainer) ([]error, error) {
			client := s.clientProviderFunc(s.db, metadataSQL(s.buildTableMetadataSQL(), c), s.logger)
			rows, err := metadataRows(ctx, timeout, client, int64(limit)+1)
			if err != nil {
				return nil, err
			}
			rows, truncated := trimToCap(rows, limit)
			if truncated {
				s.warnTruncated(tableMetadataKind, c, limit)
			}
			if len(rows) == 0 {
				s.logNoTables(ctx, c, timeout)
			}

			var rowErrs []error
			for _, row := range rows {
				table := row[schemaNameCol] + "." + row[tableNameCol]
				fail := func(col string, err error) {
					rowErrs = append(rowErrs, fmt.Errorf("failed to parse %s for table %s: %w", col, table, err))
				}
				columns, err := parseOracleMetadataColumns(row[columnsCol])
				if err != nil {
					fail(columnsCol, err)
					continue
				}
				indexes, err := parseOracleMetadataIndexes(row[indexesCol])
				if err != nil {
					fail(indexesCol, err)
					continue
				}
				foreignKeys, err := parseOracleMetadataForeignKeys(row[foreignKeysCol])
				if err != nil {
					fail(foreignKeysCol, err)
					continue
				}
				partitions, err := parseOracleMetadataPartitions(row[partitionsCol])
				if err != nil {
					fail(partitionsCol, err)
					continue
				}
				namespace := row[dbNamespaceCol]
				if namespace == "" {
					namespace = c.name
				}
				s.lb.RecordDbServerTableMetadataEvent(
					ctx,
					timestamp,
					namespace,
					dbSystemNameVal,
					columns,
					foreignKeys,
					indexes,
					row[isMaterializedViewCol] == "Y",
					row[tableNameCol],
					partitions,
					row[schemaNameCol],
				)
				recorded++
			}
			return rowErrs, nil
		})

	if recorded > 0 {
		s.lb.Emit(metadata.WithLogsResource(rb.Emit())).ResourceLogs().MoveAndAppendTo(logs.ResourceLogs())
	}
	return err
}

// logNoTables explains a container with no tables. An empty database is normal, so it only
// warns when the container's dictionary rows are hidden from this user: every visible
// container lists at least its Oracle-maintained users.
func (s *oracleScraper) logNoTables(ctx context.Context, c metadataContainer, timeout time.Duration) {
	logger := s.logger.With(zap.String("container", c.name))
	if !s.useCDBTableMetadataViews || c.id == cdbRootContainerID {
		logger.Debug("oracledbreceiver: no tables returned")
		return
	}
	probe := fmt.Sprintf("SELECT 1 FROM CDB_USERS WHERE CON_ID = %d AND ROWNUM = 1", c.id)
	rows, err := metadataRows(ctx, timeout, s.clientProviderFunc(s.db, probe, s.logger))
	switch {
	case err != nil:
		logger.Debug("oracledbreceiver: no tables returned, and the container could not be checked for hidden rows", zap.Error(err))
	case len(rows) == 0:
		logger.Warn("oracledbreceiver: no tables returned for container; its dictionary rows are hidden from this user. Check that the CDB_* grants were made with CONTAINER=ALL and that the user's container-data attribute includes this container")
	default:
		logger.Debug("oracledbreceiver: no tables returned")
	}
}

// collectViewMetadata collects db.server.view_metadata: a structural inventory of the views
// of each container, capped per container.
func (s *oracleScraper) collectViewMetadata(ctx context.Context, logs plog.Logs, collectionTime time.Time) error {
	const (
		schemaNameCol  = "SCHEMA_NAME"
		viewNameCol    = "VIEW_NAME"
		dbNamespaceCol = "DB_NAMESPACE"
		columnsCol     = "COLUMNS_JSON"
		definitionCol  = "DEFINITION"
	)

	timeout := s.viewMetadataCfg.QueryTimeout
	limit := metadataLimit(s.viewMetadataCfg.MaxViews)
	timestamp := pcommon.NewTimestampFromTime(collectionTime)
	rb := s.setupResourceBuilder(s.lb.NewResourceBuilder())
	recorded := 0

	err := s.forEachMetadataContainer(ctx, viewMetadataKind, timeout, s.viewGate,
		func(ctx context.Context, c metadataContainer) ([]error, error) {
			client := s.clientProviderFunc(s.db, metadataSQL(s.buildViewMetadataSQL(), c), s.logger)
			rows, err := metadataRows(ctx, timeout, client, int64(limit)+1)
			if err != nil {
				return nil, err
			}
			rows, truncated := trimToCap(rows, limit)
			if truncated {
				s.warnTruncated(viewMetadataKind, c, limit)
			}

			var rowErrs []error
			for _, row := range rows {
				columns, err := parseOracleMetadataColumns(row[columnsCol])
				if err != nil {
					rowErrs = append(rowErrs, fmt.Errorf("failed to parse %s for view %s.%s: %w",
						columnsCol, row[schemaNameCol], row[viewNameCol], err))
					continue
				}
				namespace := row[dbNamespaceCol]
				if namespace == "" {
					namespace = c.name
				}
				s.lb.RecordDbServerViewMetadataEvent(
					ctx,
					timestamp,
					namespace,
					dbSystemNameVal,
					columns,
					row[viewNameCol],
					row[schemaNameCol],
					row[definitionCol],
				)
				recorded++
			}
			return rowErrs, nil
		})

	if recorded > 0 {
		s.lb.Emit(metadata.WithLogsResource(rb.Emit())).ResourceLogs().MoveAndAppendTo(logs.ResourceLogs())
	}
	return err
}
