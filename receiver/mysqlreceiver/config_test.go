// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package mysqlreceiver // import "github.com/open-telemetry/opentelemetry-collector-contrib/receiver/mysqlreceiver"

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/config/confignet"
	"go.opentelemetry.io/collector/confmap/confmaptest"

	"github.com/open-telemetry/opentelemetry-collector-contrib/receiver/mysqlreceiver/internal/metadata"
)

func TestLoadConfig(t *testing.T) {
	cm, err := confmaptest.LoadConf(filepath.Join("testdata", "config.yaml"))
	require.NoError(t, err)

	factory := NewFactory()
	cfg := factory.CreateDefaultConfig()

	sub, err := cm.Sub(component.NewIDWithName(metadata.Type, "").String())
	require.NoError(t, err)
	require.NoError(t, sub.Unmarshal(cfg))

	expected := factory.CreateDefaultConfig().(*Config)
	expected.AddrConfig.Endpoint = "localhost:3306"
	expected.Username = "otel"
	expected.Password = "${env:MYSQL_PASSWORD}"
	expected.Database = "otel"
	expected.ControllerConfig.CollectionInterval = 10 * time.Second
	// This defaults to true when tls is omitted from the configmap.
	expected.TLS.Insecure = true

	require.Equal(t, expected, cfg)
}

func TestLoadConfigDefaultTLS(t *testing.T) {
	cm, err := confmaptest.LoadConf(filepath.Join("testdata", "config.yaml"))
	require.NoError(t, err)

	factory := NewFactory()
	cfg := factory.CreateDefaultConfig()

	sub, err := cm.Sub(component.NewIDWithName(metadata.Type, "").String() + "/default_tls")
	require.NoError(t, err)
	require.NoError(t, sub.Unmarshal(cfg))

	expected := factory.CreateDefaultConfig().(*Config)
	expected.AddrConfig.Endpoint = "localhost:3306"
	expected.Username = "otel"
	expected.Password = "${env:MYSQL_PASSWORD}"
	expected.Database = "otel"
	expected.ControllerConfig.CollectionInterval = 10 * time.Second
	// This defaults to false when tls is defined in the configmap.
	expected.TLS.Insecure = false
	expected.TLS.ServerName = "localhost"

	require.Equal(t, expected, cfg)
}

func TestConfigValidate_UnixSocketEndpoint(t *testing.T) {
	cfg := createDefaultConfig().(*Config)
	cfg.Username = "otel"
	cfg.AddrConfig.Transport = confignet.TransportTypeUnix
	cfg.AddrConfig.Endpoint = "/var/run/mysqld/mysqld.sock"

	require.NoError(t, cfg.Validate())
}

func TestConfigValidate_UnixSocketMissingEndpoint(t *testing.T) {
	cfg := createDefaultConfig().(*Config)
	cfg.Username = "otel"
	cfg.AddrConfig.Transport = confignet.TransportTypeUnix
	cfg.AddrConfig.Endpoint = ""

	err := cfg.Validate()
	require.Error(t, err)
	assert.Contains(t, err.Error(), ErrNoEndpoint)
}

func TestConfigValidate_TCPEndpointWithoutPort(t *testing.T) {
	cfg := createDefaultConfig().(*Config)
	cfg.Username = "otel"
	cfg.AddrConfig.Transport = confignet.TransportTypeTCP
	cfg.AddrConfig.Endpoint = "localhost"

	require.NoError(t, cfg.Validate())
}

func TestConfigValidate_TCPMissingEndpoint(t *testing.T) {
	cfg := createDefaultConfig().(*Config)
	cfg.Username = "otel"
	cfg.AddrConfig.Transport = confignet.TransportTypeTCP
	cfg.AddrConfig.Endpoint = ""

	err := cfg.Validate()
	require.Error(t, err)
	assert.Contains(t, err.Error(), ErrNoEndpoint)
}

// db.server.query_plan reports plans collected for the other two events, so on its own it reports
// nothing.
func TestConfigValidate_QueryPlanEventWithoutSource(t *testing.T) {
	cfg := createDefaultConfig().(*Config)
	cfg.Username = "otel"
	cfg.LogsBuilderConfig.Events.DbServerQueryPlan.Enabled = true

	err := cfg.Validate()
	require.Error(t, err)
	assert.Contains(t, err.Error(), ErrQueryPlanWithoutSource)
}

func TestConfigValidate_QueryPlanEventWithSource(t *testing.T) {
	for _, tc := range []struct {
		name   string
		enable func(cfg *Config)
	}{
		{
			name:   "top query",
			enable: func(cfg *Config) { cfg.LogsBuilderConfig.Events.DbServerTopQuery.Enabled = true },
		},
		{
			name:   "query sample",
			enable: func(cfg *Config) { cfg.LogsBuilderConfig.Events.DbServerQuerySample.Enabled = true },
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := createDefaultConfig().(*Config)
			cfg.Username = "otel"
			cfg.LogsBuilderConfig.Events.DbServerQueryPlan.Enabled = true
			tc.enable(cfg)

			require.NoError(t, cfg.Validate())
		})
	}
}

func TestConfigValidate_MetadataDefaultsAreValid(t *testing.T) {
	cfg := createDefaultConfig().(*Config)
	cfg.Username = "otel"
	cfg.LogsBuilderConfig.Events.DbServerTableMetadata.Enabled = true
	cfg.LogsBuilderConfig.Events.DbServerViewMetadata.Enabled = true

	require.NoError(t, cfg.Validate())
}

func TestConfigValidate_MetadataCollection(t *testing.T) {
	for _, tc := range []struct {
		name    string
		mutate  func(cfg *Config)
		wantErr string
	}{
		{
			name:    "table negative interval",
			mutate:  func(cfg *Config) { cfg.TableMetadataCollection.CollectionInterval = -time.Second },
			wantErr: "`table_metadata_collection.collection_interval` must not be less than 0",
		},
		{
			name: "table zero max_tables when enabled",
			mutate: func(cfg *Config) {
				cfg.LogsBuilderConfig.Events.DbServerTableMetadata.Enabled = true
				cfg.TableMetadataCollection.MaxTables = 0
			},
			wantErr: "`table_metadata_collection.max_tables` must be greater than 0",
		},
		{
			name: "table zero max_tables when disabled",
			mutate: func(cfg *Config) {
				cfg.TableMetadataCollection.MaxTables = 0
			},
		},
		{
			name: "table zero query_timeout when enabled",
			mutate: func(cfg *Config) {
				cfg.LogsBuilderConfig.Events.DbServerTableMetadata.Enabled = true
				cfg.TableMetadataCollection.QueryTimeout = 0
			},
			wantErr: "`table_metadata_collection.query_timeout` must be greater than 0",
		},
		{
			name: "table negative query_timeout when enabled",
			mutate: func(cfg *Config) {
				cfg.LogsBuilderConfig.Events.DbServerTableMetadata.Enabled = true
				cfg.TableMetadataCollection.QueryTimeout = -time.Second
			},
			wantErr: "`table_metadata_collection.query_timeout` must not be less than 0",
		},
		{
			name:    "table negative query_timeout when disabled",
			mutate:  func(cfg *Config) { cfg.TableMetadataCollection.QueryTimeout = -time.Second },
			wantErr: "`table_metadata_collection.query_timeout` must not be less than 0",
		},
		{
			name:   "table zero query_timeout when disabled",
			mutate: func(cfg *Config) { cfg.TableMetadataCollection.QueryTimeout = 0 },
		},
		{
			name:    "view negative interval",
			mutate:  func(cfg *Config) { cfg.ViewMetadataCollection.CollectionInterval = -time.Second },
			wantErr: "`view_metadata_collection.collection_interval` must not be less than 0",
		},
		{
			name: "view zero max_views when enabled",
			mutate: func(cfg *Config) {
				cfg.LogsBuilderConfig.Events.DbServerViewMetadata.Enabled = true
				cfg.ViewMetadataCollection.MaxViews = 0
			},
			wantErr: "`view_metadata_collection.max_views` must be greater than 0",
		},
		{
			name: "view zero max_views when disabled",
			mutate: func(cfg *Config) {
				cfg.ViewMetadataCollection.MaxViews = 0
			},
		},
		{
			name: "view zero query_timeout when enabled",
			mutate: func(cfg *Config) {
				cfg.LogsBuilderConfig.Events.DbServerViewMetadata.Enabled = true
				cfg.ViewMetadataCollection.QueryTimeout = 0
			},
			wantErr: "`view_metadata_collection.query_timeout` must be greater than 0",
		},
		{
			name:    "view negative query_timeout when disabled",
			mutate:  func(cfg *Config) { cfg.ViewMetadataCollection.QueryTimeout = -time.Second },
			wantErr: "`view_metadata_collection.query_timeout` must not be less than 0",
		},
		{
			name:   "view zero query_timeout when disabled",
			mutate: func(cfg *Config) { cfg.ViewMetadataCollection.QueryTimeout = 0 },
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := createDefaultConfig().(*Config)
			cfg.Username = "otel"
			tc.mutate(cfg)

			err := cfg.Validate()
			if tc.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantErr)
		})
	}
}

func TestConfigValidate_MetadataErrorsAreAllReported(t *testing.T) {
	cfg := createDefaultConfig().(*Config)
	cfg.Username = "otel"
	cfg.LogsBuilderConfig.Events.DbServerTableMetadata.Enabled = true
	cfg.LogsBuilderConfig.Events.DbServerViewMetadata.Enabled = true
	cfg.TableMetadataCollection.MaxTables = 0
	cfg.ViewMetadataCollection.QueryTimeout = 0

	err := cfg.Validate()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "`table_metadata_collection.max_tables`")
	assert.Contains(t, err.Error(), "`view_metadata_collection.query_timeout`")
}

func TestLoadConfigMetadataCollection(t *testing.T) {
	cm, err := confmaptest.LoadConf(filepath.Join("testdata", "config.yaml"))
	require.NoError(t, err)

	cfg := createDefaultConfig().(*Config)
	sub, err := cm.Sub(component.NewIDWithName(metadata.Type, "metadata").String())
	require.NoError(t, err)
	require.NoError(t, sub.Unmarshal(cfg))

	assert.Equal(t, 5*time.Minute, cfg.TableMetadataCollection.CollectionInterval)
	assert.Equal(t, uint(50), cfg.TableMetadataCollection.MaxTables)
	assert.Equal(t, 20*time.Second, cfg.TableMetadataCollection.QueryTimeout)
	assert.Equal(t, 15*time.Minute, cfg.ViewMetadataCollection.CollectionInterval)
	assert.Equal(t, uint(70), cfg.ViewMetadataCollection.MaxViews)
	assert.Equal(t, 30*time.Second, cfg.ViewMetadataCollection.QueryTimeout)
}
