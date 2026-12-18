// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package oracledbreceiver // import "github.com/open-telemetry/opentelemetry-collector-contrib/receiver/oracledbreceiver"

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/sijms/go-ora/v2/network"
)

const (
	// oraTableOrViewMissing is how a missing SELECT grant on a dictionary view surfaces.
	oraTableOrViewMissing = 942
	oraInsufficientPriv   = 1031
)

var oraCodePattern = regexp.MustCompile(`ORA-(\d{5})`)

// oraErrorCode returns the ORA error number carried by err, from the driver error when
// present and from the message text otherwise.
func oraErrorCode(err error) (int, bool) {
	if err == nil {
		return 0, false
	}
	var oraErr *network.OracleError
	if errors.As(err, &oraErr) && oraErr.ErrCode != 0 {
		return oraErr.ErrCode, true
	}
	m := oraCodePattern.FindStringSubmatch(err.Error())
	if m == nil {
		return 0, false
	}
	code, convErr := strconv.Atoi(m[1])
	if convErr != nil {
		return 0, false
	}
	return code, true
}

func isMissingGrant(err error) bool {
	code, ok := oraErrorCode(err)
	return ok && (code == oraTableOrViewMissing || code == oraInsufficientPriv)
}

func wrapMetadataError(kind, container string, err error) error {
	return fmt.Errorf("%s metadata for container %q: %w", kind, container, err)
}

func missingGrantError(kind, container string, missing []string, err error) error {
	return fmt.Errorf("%s metadata for container %q: missing SELECT on %s; see the README grants section: %w",
		kind, container, strings.Join(missing, ", "), err)
}
