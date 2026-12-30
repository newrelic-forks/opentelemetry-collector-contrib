// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package profilevalueprocessor // import "github.com/newrelic-forks/opentelemetry-collector-contrib/processor/profilevalueprocessor"

import (
	"context"

	"github.com/newrelic-forks/opentelemetry-collector-contrib/processor/profilevalueprocessor/internal/metadata"
	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/consumer/xconsumer"
	"go.opentelemetry.io/collector/processor"
	"go.opentelemetry.io/collector/processor/processorhelper/xprocessorhelper"
	"go.opentelemetry.io/collector/processor/xprocessor"
)

// NewFactory returns a new factory for the profilevalue processor.
func NewFactory() processor.Factory {
	return xprocessor.NewFactory(
		metadata.Type,
		createDefaultConfig,
		xprocessor.WithProfiles(createProfiles, metadata.ProfilesStability),
	)
}

func createDefaultConfig() component.Config {
	return &Config{}
}

func createProfiles(ctx context.Context, set processor.Settings, cfg component.Config, next xconsumer.Profiles) (xprocessor.Profiles, error) {
	return xprocessorhelper.NewProfiles(ctx, set, cfg, next, processProfiles)
}
