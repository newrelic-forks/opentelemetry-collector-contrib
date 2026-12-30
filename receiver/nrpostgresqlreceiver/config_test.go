// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package nrpostgresqlreceiver

import (
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/newrelic-forks/opentelemetry-collector-contrib/receiver/nrpostgresqlreceiver/internal/metadata"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/config/confignet"
	"go.opentelemetry.io/collector/config/configtls"
	"go.opentelemetry.io/collector/confmap"
	"go.opentelemetry.io/collector/confmap/confmaptest"
)

func TestValidate(t *testing.T) {
	testCases := []struct {
		desc                  string
		defaultConfigModifier func(cfg *Config)
		expected              []error
	}{
		{
			desc:                  "missing username and password",
			defaultConfigModifier: func(*Config) {},
			expected: []error{
				errors.New(ErrNoUsername),
				errors.New(ErrNoPassword),
			},
		},
		{
			desc: "missing password",
			defaultConfigModifier: func(cfg *Config) {
				cfg.Username = "otel"
			},
			expected: []error{
				errors.New(ErrNoPassword),
			},
		},
		{
			desc: "missing username",
			defaultConfigModifier: func(cfg *Config) {
				cfg.Password = "otel"
			},
			expected: []error{
				errors.New(ErrNoUsername),
			},
		},
		{
			desc: "bad endpoint",
			defaultConfigModifier: func(cfg *Config) {
				cfg.Username = "otel"
				cfg.Password = "otel"
				cfg.AddrConfig.Endpoint = "open-telemetry"
			},
			expected: []error{
				errors.New(ErrHostPort),
			},
		},
		{
			desc: "bad transport",
			defaultConfigModifier: func(cfg *Config) {
				cfg.Username = "otel"
				cfg.Password = "otel"
				cfg.AddrConfig.Transport = "udp"
			},
			expected: []error{
				errors.New(ErrTransportsSupported),
			},
		},
		{
			desc: "unsupported SSL params",
			defaultConfigModifier: func(cfg *Config) {
				cfg.Username = "otel"
				cfg.Password = "otel"
				cfg.ClientConfig.ServerName = "notlocalhost"
				cfg.ClientConfig.MinVersion = "1.0"
				cfg.ClientConfig.MaxVersion = "1.0"
			},
			expected: []error{
				fmt.Errorf(ErrNotSupported, "ServerName"),
				fmt.Errorf(ErrNotSupported, "MaxVersion"),
				fmt.Errorf(ErrNotSupported, "MinVersion"),
			},
		},
		{
			desc: "no error",
			defaultConfigModifier: func(cfg *Config) {
				cfg.Username = "otel"
				cfg.Password = "otel"
			},
			expected: nil,
		},
		{
			desc: "connect_database outside databases is not a config error",
			defaultConfigModifier: func(cfg *Config) {
				cfg.Username = "otel"
				cfg.Password = "otel"
				cfg.ConnectDatabase = "monitoring"
				cfg.Databases = []string{"mydb"}
			},
			expected: nil,
		},
		{
			desc: "empty connect_database is a config error",
			defaultConfigModifier: func(cfg *Config) {
				cfg.Username = "otel"
				cfg.Password = "otel"
				cfg.ConnectDatabase = ""
			},
			expected: []error{
				errors.New(ErrEmptyConnectDatabase),
			},
		},
		{
			desc: "whitespace-only connect_database is a config error",
			defaultConfigModifier: func(cfg *Config) {
				cfg.Username = "otel"
				cfg.Password = "otel"
				cfg.ConnectDatabase = "   "
			},
			expected: []error{
				errors.New(ErrEmptyConnectDatabase),
			},
		},
		{
			desc: "valid unqualified explain function name",
			defaultConfigModifier: func(cfg *Config) {
				cfg.Username = "otel"
				cfg.Password = "otel"
				cfg.TopQueryCollection.ExplainFunctionName = "explain_statement"
			},
			expected: nil,
		},
		{
			desc: "valid schema-qualified explain function name",
			defaultConfigModifier: func(cfg *Config) {
				cfg.Username = "otel"
				cfg.Password = "otel"
				cfg.TopQueryCollection.ExplainFunctionName = "otel.explain_statement"
			},
			expected: nil,
		},
		{
			desc: "empty explain function name is valid (disables the feature)",
			defaultConfigModifier: func(cfg *Config) {
				cfg.Username = "otel"
				cfg.Password = "otel"
				cfg.TopQueryCollection.ExplainFunctionName = ""
			},
			expected: nil,
		},
		{
			desc: "explain function name with too many dots is rejected",
			defaultConfigModifier: func(cfg *Config) {
				cfg.Username = "otel"
				cfg.Password = "otel"
				cfg.TopQueryCollection.ExplainFunctionName = "a.b.c"
			},
			expected: []error{
				errors.New(ErrInvalidExplainFunctionName),
			},
		},
		{
			desc: "explain function name with SQL injection attempt is rejected",
			defaultConfigModifier: func(cfg *Config) {
				cfg.Username = "otel"
				cfg.Password = "otel"
				cfg.TopQueryCollection.ExplainFunctionName = "explain_statement; DROP TABLE orders"
			},
			expected: []error{
				errors.New(ErrInvalidExplainFunctionName),
			},
		},
		{
			desc: "explain function name starting with a digit is rejected",
			defaultConfigModifier: func(cfg *Config) {
				cfg.Username = "otel"
				cfg.Password = "otel"
				cfg.TopQueryCollection.ExplainFunctionName = "1explain"
			},
			expected: []error{
				errors.New(ErrInvalidExplainFunctionName),
			},
		},
		{
			desc: "query plan event without top query event",
			defaultConfigModifier: func(cfg *Config) {
				cfg.Username = "otel"
				cfg.Password = "otel"
				cfg.LogsBuilderConfig.Events.DbServerQueryPlan.Enabled = true
			},
			expected: []error{
				errQueryPlanWithoutTopQuery,
			},
		},
	}
	for _, tC := range testCases {
		t.Run(tC.desc, func(t *testing.T) {
			factory := NewFactory()
			cfg := factory.CreateDefaultConfig().(*Config)
			tC.defaultConfigModifier(cfg)
			actual := confmap.Validate(cfg)
			if len(tC.expected) > 0 {
				for _, err := range tC.expected {
					require.ErrorContains(t, actual, err.Error())
				}
			}
		})
	}
}

func TestValidateTopProcedureCollection(t *testing.T) {
	testCases := []struct {
		desc      string
		configure func(cfg *Config)
		wantErr   string
	}{
		{
			desc: "both events with the default settings",
			configure: func(cfg *Config) {
				cfg.LogsBuilderConfig.Events.DbServerTopProcedure.Enabled = true
				cfg.LogsBuilderConfig.Events.DbServerProcedureDefinition.Enabled = true
			},
		},
		{
			desc: "zero settings while the events are disabled",
			configure: func(cfg *Config) {
				cfg.TopProcedureCollection = TopProcedureCollection{}
			},
		},
		{
			desc: "procedure definition event without top procedure event",
			configure: func(cfg *Config) {
				cfg.LogsBuilderConfig.Events.DbServerProcedureDefinition.Enabled = true
			},
			wantErr: errProcedureDefinitionWithoutTopProcedure.Error(),
		},
		{
			desc: "max_procedure_sample_count above the limit",
			configure: func(cfg *Config) {
				cfg.TopProcedureCollection.MaxProcedureSampleCount = maxProcedureSampleCount + 1
			},
			wantErr: "'top_procedure_collection.max_procedure_sample_count' must be between 1 and 10000",
		},
		{
			desc: "top_procedure_count above max_procedure_sample_count",
			configure: func(cfg *Config) {
				cfg.TopProcedureCollection.TopProcedureCount = cfg.TopProcedureCollection.MaxProcedureSampleCount + 1
			},
			wantErr: "'top_procedure_collection.top_procedure_count' must be less than or equal to 'max_procedure_sample_count'",
		},
		{
			desc: "zero top_procedure_count with the top procedure event",
			configure: func(cfg *Config) {
				cfg.LogsBuilderConfig.Events.DbServerTopProcedure.Enabled = true
				cfg.TopProcedureCollection.TopProcedureCount = 0
			},
			wantErr: "'top_procedure_collection' counts must be greater than 0 when 'db.server.top_procedure' is enabled",
		},
		{
			desc: "negative collection_interval",
			configure: func(cfg *Config) {
				cfg.TopProcedureCollection.CollectionInterval = -time.Second
			},
			wantErr: "'top_procedure_collection.collection_interval' must not be negative",
		},
		{
			desc: "definition_max_length above the limit",
			configure: func(cfg *Config) {
				cfg.TopProcedureCollection.DefinitionMaxLength = maxDefinitionLength + 1
			},
			wantErr: "'top_procedure_collection.definition_max_length' must be at most 100000",
		},
		{
			desc: "zero definition_max_length with the procedure definition event",
			configure: func(cfg *Config) {
				cfg.LogsBuilderConfig.Events.DbServerTopProcedure.Enabled = true
				cfg.LogsBuilderConfig.Events.DbServerProcedureDefinition.Enabled = true
				cfg.TopProcedureCollection.DefinitionMaxLength = 0
			},
			wantErr: "'top_procedure_collection.definition_max_length' must be greater than 0 when 'db.server.procedure_definition' is enabled",
		},
	}
	for _, tC := range testCases {
		t.Run(tC.desc, func(t *testing.T) {
			cfg := NewFactory().CreateDefaultConfig().(*Config)
			cfg.Username = "otel"
			cfg.Password = "otel"
			tC.configure(cfg)
			err := confmap.Validate(cfg)
			if tC.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tC.wantErr)
		})
	}
}

func TestLoadConfig(t *testing.T) {
	cm, confErr := confmaptest.LoadConf(filepath.Join("testdata", "config.yaml"))
	require.NoError(t, confErr)

	factory := NewFactory()
	cfg := factory.CreateDefaultConfig()

	t.Run("postgresql/minimal", func(t *testing.T) {
		sub, err := cm.Sub(component.NewIDWithName(metadata.Type, "minimal").String())
		require.NoError(t, err)
		require.NoError(t, sub.Unmarshal(cfg))

		expected := factory.CreateDefaultConfig().(*Config)
		expected.AddrConfig.Endpoint = "localhost:5432"
		expected.Username = "otel"
		expected.Password = "${env:POSTGRESQL_PASSWORD}"
		expected.TopQueryCollection.TopNQuery = 1234
		expected.TopQueryCollection.QueryPlanCacheTTL = time.Second * 123
		require.Equal(t, expected, cfg)
	})

	cfg = factory.CreateDefaultConfig()

	t.Run("postgresql/pool", func(t *testing.T) {
		sub, err := cm.Sub(component.NewIDWithName(metadata.Type, "pool").String())
		require.NoError(t, err)
		require.NoError(t, sub.Unmarshal(cfg))

		expected := factory.CreateDefaultConfig().(*Config)
		expected.AddrConfig.Endpoint = "localhost:5432"
		expected.AddrConfig.Transport = confignet.TransportTypeTCP
		expected.Username = "otel"
		expected.Password = "${env:POSTGRESQL_PASSWORD}"
		expected.ConnectionPool = ConnectionPool{
			MaxIdleTime: ptr(30 * time.Second),
			MaxIdle:     new(5),
		}

		require.Equal(t, expected, cfg)
	})

	cfg = factory.CreateDefaultConfig()

	t.Run("postgresql/all", func(t *testing.T) {
		sub, err := cm.Sub(component.NewIDWithName(metadata.Type, "all").String())
		require.NoError(t, err)
		require.NoError(t, sub.Unmarshal(cfg))

		expected := factory.CreateDefaultConfig().(*Config)
		expected.AddrConfig.Endpoint = "localhost:5432"
		expected.AddrConfig.Transport = confignet.TransportTypeTCP
		expected.Username = "otel"
		expected.Password = "${env:POSTGRESQL_PASSWORD}"
		expected.Databases = []string{"otel"}
		expected.ExcludeDatabases = []string{"template0"}
		expected.ConnectDatabase = "monitoring"
		expected.ControllerConfig.CollectionInterval = 10 * time.Second
		expected.ClientConfig = configtls.ClientConfig{
			Insecure:           false,
			InsecureSkipVerify: false,
			Config: configtls.Config{
				CAFile:   "/home/otel/authorities.crt",
				CertFile: "/home/otel/mypostgrescert.crt",
				KeyFile:  "/home/otel/mypostgreskey.key",
			},
		}
		expected.ConnectionPool = ConnectionPool{
			MaxIdleTime: ptr(30 * time.Second),
			MaxLifetime: ptr(time.Minute),
			MaxIdle:     new(5),
			MaxOpen:     new(10),
		}
		expected.TopProcedureCollection = TopProcedureCollection{
			MaxProcedureSampleCount: 500,
			TopProcedureCount:       50,
			CollectionInterval:      30 * time.Second,
			DefinitionMaxLength:     2000,
		}

		require.Equal(t, expected, cfg)
	})
}

func ptr[T any](value T) *T {
	return new(value)
}
