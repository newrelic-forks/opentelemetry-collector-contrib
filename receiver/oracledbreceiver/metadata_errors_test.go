// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package oracledbreceiver

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/sijms/go-ora/v2/network"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestOraErrorCode(t *testing.T) {
	tests := []struct {
		name   string
		err    error
		want   int
		wantOK bool
	}{
		{name: "driver error wrapped", err: fmt.Errorf("x: %w", &network.OracleError{ErrCode: 942}), want: 942, wantOK: true},
		{name: "text 942", err: errors.New("ORA-00942: table or view does not exist"), want: 942, wantOK: true},
		{name: "text 1031", err: errors.New("ORA-01031: insufficient privileges"), want: 1031, wantOK: true},
		{name: "no code", err: errors.New("connection reset")},
		{name: "nil", err: nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := oraErrorCode(tc.err)
			assert.Equal(t, tc.wantOK, ok)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestIsMissingGrant(t *testing.T) {
	assert.True(t, isMissingGrant(errors.New("ORA-00942: table or view does not exist")))
	assert.True(t, isMissingGrant(&network.OracleError{ErrCode: 1031}))
	assert.False(t, isMissingGrant(errors.New("ORA-01017: invalid username/password")))
	assert.False(t, isMissingGrant(errors.New("ORA-01013: user requested cancel of current operation")))
	assert.False(t, isMissingGrant(context.DeadlineExceeded))
	assert.False(t, isMissingGrant(errors.New("plain")))
}

func TestMissingGrantMessageNamesViews(t *testing.T) {
	cause := errors.New("ORA-00942: table or view does not exist")
	err := missingGrantError("table", "FREEPDB1", []string{"CDB_MVIEWS", "CDB_USERS"}, cause)
	require.ErrorIs(t, err, cause)
	for _, want := range []string{"table metadata", "FREEPDB1", "CDB_MVIEWS, CDB_USERS", "README"} {
		assert.Contains(t, err.Error(), want)
	}
}

func TestWrapMetadataErrorKeepsCause(t *testing.T) {
	cause := errors.New("boom")
	err := wrapMetadataError("table", "X", cause)
	require.ErrorIs(t, err, cause)
	assert.Equal(t, `table metadata for container "X": boom`, err.Error())
}
