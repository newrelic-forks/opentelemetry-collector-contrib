// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package nrserviceidprocessor // import "github.com/newrelic-forks/opentelemetry-collector-contrib/processor/nrserviceidprocessor"

import (
	"errors"

	"go.opentelemetry.io/collector/component"
)

// Config defines the configuration of the nrserviceid processor.
type Config struct {
	// Extension is the ID of the nrserviceid extension the processor resolves names through.
	Extension component.ID `mapstructure:"extension"`

	// DropUnidentifiedProfiles drops the eBPF profiler's profiles whose process the eBPF agent has
	// not identified (no named entity for it), instead of passing them on as received.
	DropUnidentifiedProfiles bool `mapstructure:"drop_unidentified_profiles"`

	// prevent unkeyed literal initialization
	_ struct{}
}

// Validate checks that the extension is set.
func (cfg *Config) Validate() error {
	if cfg.Extension == (component.ID{}) {
		return errors.New(`"extension" is required`)
	}
	return nil
}
