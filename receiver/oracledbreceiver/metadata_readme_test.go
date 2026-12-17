// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package oracledbreceiver

import (
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Keeps the documented grants in step with the views the queries read.
func TestReadmeListsEveryProbedView(t *testing.T) {
	raw, err := os.ReadFile("README.md")
	require.NoError(t, err)
	readme := string(raw)

	for _, view := range metadataViewList("DBA_", true, true) {
		assert.Contains(t, readme, "GRANT SELECT ON "+view+" TO <username>;", view)
	}
	for _, view := range metadataViewList("CDB_", true, true) {
		assert.Contains(t, readme, "GRANT SELECT ON "+view+" TO <username> CONTAINER=ALL;", view)
	}
}

func TestReadmeMakesNoUnbackedClaims(t *testing.T) {
	raw, err := os.ReadFile("README.md")
	require.NoError(t, err)
	lower := strings.ToLower(string(raw))
	assert.NotContains(t, lower, "updatab")
	assert.NotContains(t, lower, "precedent")
	assert.Contains(t, lower, "has no startup probe", "single-database connections are not probed at startup")
}

func TestReadmeTableMetadataSectionListsContainersGrant(t *testing.T) {
	raw, err := os.ReadFile("README.md")
	require.NoError(t, err)
	readme := string(raw)
	start := strings.Index(readme, "### `db.server.table_metadata` and `db.server.view_metadata`")
	require.GreaterOrEqual(t, start, 0)
	section := readme[start:]
	if end := strings.Index(section[4:], "\n### "); end >= 0 {
		section = section[:end+4]
	}
	assert.Contains(t, section, "GRANT SELECT ON V_$CONTAINERS TO <username>;")
}

func TestReadmeDocumentsCDBRootRequirements(t *testing.T) {
	raw, err := os.ReadFile("README.md")
	require.NoError(t, err)
	readme := string(raw)
	assert.Contains(t, readme, "SET CONTAINER_DATA=ALL CONTAINER=CURRENT")
	assert.Contains(t, readme, "GRANT SELECT ON V_$INSTANCE TO <username>;")
	assert.Contains(t, readme, "GRANT SELECT ON V_$DATABASE TO <username>;")
	assert.Contains(t, readme, "missing SELECT on DBA_*")
	assert.Contains(t, readme, "truncated at 4000 characters")
}
