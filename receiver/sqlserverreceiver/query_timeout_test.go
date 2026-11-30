// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package sqlserverreceiver

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/receiver/receivertest"
	"go.uber.org/zap"

	"github.com/open-telemetry/opentelemetry-collector-contrib/internal/sqlquery"
	"github.com/open-telemetry/opentelemetry-collector-contrib/receiver/sqlserverreceiver/internal/metadata"
)

// blockingRunClient returns rows only after its context is done, the way the driver
// reports a cancelled query: no error, and whatever was read so far.
func blockingRunClient() *sampleRunClient {
	return &sampleRunClient{run: func(ctx context.Context) ([]sqlquery.StringMap, error) {
		<-ctx.Done()
		return []sqlquery.StringMap{{"session_id": "51"}}, nil
	}}
}

// newTimeoutTestScraper builds a scraper for query using client, through the same
// wrapping the constructor applies to every client.
func newTimeoutTestScraper(t *testing.T, query string, cfg *Config, client sqlquery.DbClient) *sqlServerScraperHelper {
	t.Helper()
	s := newSQLServerScraper(
		component.NewIDWithName(metadata.Type, "timeout-test"),
		query,
		sqlquery.TelemetryConfig{},
		nil,
		func(sqlquery.Db, string, *zap.Logger, sqlquery.TelemetryConfig) sqlquery.DbClient { return client },
		receivertest.NewNopSettings(metadata.Type),
		cfg,
		newCache(1),
	)
	s.client = s.clientProviderFunc(nil, query, zap.NewNop(), sqlquery.TelemetryConfig{})
	return s
}

func TestValidateTimeouts(t *testing.T) {
	tests := map[string]struct {
		mutate  func(*Config)
		wantErr string
	}{
		"defaults are valid":                        {mutate: func(*Config) {}},
		"zero means no timeout":                     {mutate: func(c *Config) { c.QuerySample.Timeout = 0 }},
		"query sample timeout negative":             {mutate: func(c *Config) { c.QuerySample.Timeout = -time.Second }, wantErr: "query_sample_collection.timeout"},
		"query sample timeout longer than interval": {mutate: func(c *Config) { c.QuerySample.Timeout = 30 * time.Second }},
		"negative query timeout":                    {mutate: func(c *Config) { c.QueryTimeout = -time.Second }, wantErr: "query_timeout"},
		"negative top query timeout": {
			mutate:  func(c *Config) { c.TopQueryCollection.Timeout = -time.Second },
			wantErr: "top_query_collection.timeout",
		},
		"negative top procedure timeout": {
			mutate:  func(c *Config) { c.TopProcedureCollection.Timeout = -time.Second },
			wantErr: "top_procedure_collection.timeout",
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			cfg := createDefaultConfig().(*Config)
			cfg.Server = "0.0.0.0"
			cfg.Port = 1433
			cfg.Username = "sa"
			cfg.Password = "password"
			tc.mutate(cfg)

			err := cfg.Validate()
			if tc.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tc.wantErr)
		})
	}
}

func TestDeadlineClient(t *testing.T) {
	t.Run("passes rows through when the context is live", func(t *testing.T) {
		want := []sqlquery.StringMap{{"session_id": "7"}}
		client := deadlineClient{inner: &sampleRunClient{run: func(context.Context) ([]sqlquery.StringMap, error) {
			return want, nil
		}}}

		rows, err := client.QueryRows(t.Context())
		require.NoError(t, err)
		assert.Equal(t, want, rows)
	})

	t.Run("drops partial rows when the deadline ends the query", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
		defer cancel()
		client := deadlineClient{inner: blockingRunClient()}

		rows, err := client.QueryRows(ctx)
		require.ErrorIs(t, err, context.DeadlineExceeded)
		assert.Nil(t, rows)
	})
}

func TestQueryTimeoutCancelsMetricScrape(t *testing.T) {
	cfg := createDefaultConfig().(*Config)
	cfg.QueryTimeout = 50 * time.Millisecond
	// The metric is disabled by default, and disabled metrics record nothing.
	cfg.MetricsBuilderConfig.Metrics.SqlserverWorkerRequestCount.Enabled = true
	client := blockingRunClient()
	s := newTimeoutTestScraper(t, getSQLServerWorkerThreadsQuery(), cfg, client)

	// A record from an earlier run must not be emitted with a later one.
	s.mb.RecordSqlserverWorkerRequestCountDataPoint(pcommon.NewTimestampFromTime(time.Now()), 7, metadata.AttributeRequestStateWaiting)

	start := time.Now()
	_, err := s.ScrapeMetrics(t.Context())
	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Less(t, time.Since(start), 5*time.Second)

	client.run = func(context.Context) ([]sqlquery.StringMap, error) { return nil, nil }
	md, err := s.ScrapeMetrics(t.Context())
	require.NoError(t, err)
	assert.Equal(t, 0, md.DataPointCount(), "records from the failed run must not be emitted")
}

func TestQueryTimeoutCancelsTopQuery(t *testing.T) {
	cfg := createDefaultConfig().(*Config)
	cfg.TopQueryCollection.Timeout = 50 * time.Millisecond
	s := newTimeoutTestScraper(t, getSQLServerQueryTextAndPlanQuery(false), cfg, blockingRunClient())

	logs, err := s.ScrapeLogs(t.Context())
	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Equal(t, 0, logs.LogRecordCount())
}

func TestQueryWithoutTimeoutIsNotBounded(t *testing.T) {
	cfg := createDefaultConfig().(*Config)
	cfg.QueryTimeout = 0
	client := &sampleRunClient{run: func(ctx context.Context) ([]sqlquery.StringMap, error) {
		select {
		case <-ctx.Done():
			return nil, errors.New("bounded unexpectedly")
		case <-time.After(100 * time.Millisecond):
			return nil, nil
		}
	}}
	s := newTimeoutTestScraper(t, getSQLServerWorkerThreadsQuery(), cfg, client)

	_, err := s.ScrapeMetrics(t.Context())
	require.NoError(t, err)
}
