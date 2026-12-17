// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package oracledbreceiver

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/receiver/receivertest"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/open-telemetry/opentelemetry-collector-contrib/receiver/oracledbreceiver/internal/metadata"
)

type scriptedCall struct {
	sql  string
	args []any
}

type scriptedRule struct {
	contains string
	fn       func(ctx context.Context, args ...any) ([]metricRow, error)
}

// scriptedProvider answers queries by substring of the SQL text; the longest matching
// rule wins. Probes (SELECT 1 FROM ...) succeed unless a rule says otherwise. Tests are
// single goroutine, so there is no locking.
type scriptedProvider struct {
	rules    []scriptedRule
	recorded []scriptedCall
}

func newScriptedProvider() *scriptedProvider { return &scriptedProvider{} }

func (p *scriptedProvider) on(contains string, rows []metricRow, err error) *scriptedProvider {
	return p.onFunc(contains, func(context.Context, ...any) ([]metricRow, error) { return rows, err })
}

func (p *scriptedProvider) onFunc(contains string, fn func(ctx context.Context, args ...any) ([]metricRow, error)) *scriptedProvider {
	p.rules = append(p.rules, scriptedRule{contains: contains, fn: fn})
	return p
}

func (p *scriptedProvider) provider() clientProviderFunc {
	return func(_ *sql.DB, query string, _ *zap.Logger) dbClient {
		return scriptedClient{p: p, query: query}
	}
}

func (p *scriptedProvider) calls() []scriptedCall { return p.recorded }

func (p *scriptedProvider) callsMatching(contains string) []scriptedCall {
	var out []scriptedCall
	for _, c := range p.recorded {
		if strings.Contains(c.sql, contains) {
			out = append(out, c)
		}
	}
	return out
}

type scriptedClient struct {
	p     *scriptedProvider
	query string
}

func (c scriptedClient) metricRows(ctx context.Context, args ...any) ([]metricRow, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c.p.recorded = append(c.p.recorded, scriptedCall{sql: c.query, args: args})
	var best *scriptedRule
	for i := range c.p.rules {
		r := &c.p.rules[i]
		if strings.Contains(c.query, r.contains) && (best == nil || len(r.contains) > len(best.contains)) {
			best = r
		}
	}
	if best != nil {
		return best.fn(ctx, args...)
	}
	if strings.HasPrefix(c.query, "SELECT 1 FROM ") {
		return []metricRow{{}}, nil
	}
	return nil, fmt.Errorf("unscripted query: %.60s", c.query)
}

// Distinguishing fragments of the generated SQL.
const (
	containerListSQL = "CON_ID <> 2"
	dbaTableQuerySQL = "FROM DBA_TABLES t"
	dbaViewQuerySQL  = "FROM DBA_VIEWS v"
)

func cdbTableQuerySQL(conID int) string { return fmt.Sprintf("t.CON_ID = %d", conID) }
func cdbViewQuerySQL(conID int) string  { return fmt.Sprintf("v.CON_ID = %d", conID) }

func containerRows(pairs ...string) []metricRow {
	var rows []metricRow
	for i := 0; i+1 < len(pairs); i += 2 {
		rows = append(rows, metricRow{"CON_ID": pairs[i], "NAME": pairs[i+1]})
	}
	return rows
}

type metadataScraperOption func(*oracleScraper)

// inCDBRoot makes the scraper use the container-qualified queries.
func inCDBRoot() metadataScraperOption {
	return func(s *oracleScraper) {
		s.instanceInfo.isCDB = true
		s.useCDBTableMetadataViews = true
	}
}

func newMetadataScraper(t *testing.T, p *scriptedProvider, clock *fakeClock, opts ...metadataScraperOption) (*oracleScraper, *observer.ObservedLogs) {
	t.Helper()

	logsCfg := metadata.DefaultLogsBuilderConfig()
	logsCfg.Events.DbServerTableMetadata.Enabled = true
	logsCfg.Events.DbServerViewMetadata.Enabled = true

	core, observed := observer.New(zapcore.DebugLevel)
	serverAddress, serverPort, serviceInstanceID := resolveInstanceIdentity("oraclehost:1521", "oraclehost:1521/ORCL", zap.NewNop())
	tableCfg := TableMetadataCollection{MaxTables: 300, CollectionInterval: 10 * time.Minute, QueryTimeout: time.Minute}
	viewCfg := ViewMetadataCollection{MaxViews: 1000, CollectionInterval: 10 * time.Minute, QueryTimeout: time.Minute}

	s := &oracleScraper{
		logger:             zap.New(core),
		lb:                 metadata.NewLogsBuilder(logsCfg, receivertest.NewNopSettings(metadata.Type)),
		dbProviderFunc:     func() (*sql.DB, error) { return nil, nil },
		clientProviderFunc: p.provider(),
		id:                 component.ID{},
		logsBuilderConfig:  logsCfg,
		tableMetadataCfg:   tableCfg,
		viewMetadataCfg:    viewCfg,
		now:                clock.Now,
		instanceName:       "oraclehost:1521/ORCL",
		hostName:           "oraclehost:1521",
		obfuscator:         newObfuscator(),
		serviceInstanceID:  serviceInstanceID,
		serverAddress:      serverAddress,
		serverPort:         serverPort,
	}
	s.initMetadataGates()
	for _, opt := range opts {
		opt(s)
	}
	return s, observed
}

// warnings returns the messages logged at warn level.
func warnings(observed *observer.ObservedLogs) []observer.LoggedEntry {
	return observed.FilterLevelExact(zapcore.WarnLevel).All()
}
