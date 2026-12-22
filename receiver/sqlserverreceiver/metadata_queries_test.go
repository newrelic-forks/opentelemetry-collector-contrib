// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package sqlserverreceiver

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// cteBody returns the text of the named CTE, up to the start of the next one.
func cteBody(t *testing.T, query, name string) string {
	t.Helper()
	start := strings.Index(query, name+" AS (")
	require.GreaterOrEqual(t, start, 0, "CTE %s not found", name)
	rest := query[start:]
	end := strings.Index(rest, "\n),")
	if end < 0 {
		end = strings.Index(rest, "\n)\nSELECT")
	}
	require.GreaterOrEqual(t, end, 0, "end of CTE %s not found", name)
	return rest[:end]
}

// withoutComments drops SQL line comments so that assertions cannot be satisfied by one.
func withoutComments(query string) string {
	lines := strings.Split(query, "\n")
	for i, line := range lines {
		lines[i], _, _ = strings.Cut(line, "--")
	}
	return strings.Join(lines, "\n")
}

func normalized(query string) string {
	return strings.Join(strings.Fields(withoutComments(query)), " ")
}

// finalSelect returns the statement that follows the CTE list.
func finalSelect(t *testing.T, query string) string {
	t.Helper()
	idx := strings.LastIndex(query, "\n)\nSELECT")
	require.GreaterOrEqual(t, idx, 0, "final SELECT not found")
	return normalized(query[idx:])
}

// The JSON documents are built per capped row in the final SELECT. Joining separate CTEs back to
// the capped list made the server evaluate that list again for every join.
func TestTableMetadataQueryTextBuildsJSONInline(t *testing.T) {
	query := getSQLServerTableMetadataQuery()
	for _, name := range []string{"columns_json", "indexes_json", "foreign_keys_json"} {
		assert.NotContains(t, query, name+" AS (")
		assert.NotContains(t, query, "JOIN "+name)
	}
	final := finalSelect(t, query)
	assert.Equal(t, 3, strings.Count(final, "FOR JSON PATH"))
	assert.Contains(t, final, "WHERE c.object_id = st.table_id")
	assert.Contains(t, final, "WHERE i.object_id = st.table_id AND i.type <> 0")
	assert.Contains(t, final, "WHERE FK.parent_object_id = st.table_id")
	for _, alias := range []string{"AS columns_json", "AS indexes_json", "AS foreign_keys_json"} {
		assert.Contains(t, final, alias)
	}
	assert.Equal(t, 0, strings.Count(normalized(cteBody(t, query, "schema_tables")), "FOR JSON"))
}

func TestViewMetadataQueryTextBuildsJSONInline(t *testing.T) {
	query := getSQLServerViewMetadataQuery()
	assert.NotContains(t, query, "columns_json AS (")
	assert.NotContains(t, query, "JOIN columns_json")
	final := finalSelect(t, query)
	assert.Equal(t, 1, strings.Count(final, "FOR JSON PATH"))
	assert.Contains(t, final, "WHERE c.object_id = sv.view_id")
	assert.Contains(t, final, "AS columns_json")
}

func TestMetadataQueryTextsKeepGuardAndDeadlockPriority(t *testing.T) {
	for _, query := range []string{getSQLServerTableMetadataQuery(), getSQLServerViewMetadataQuery()} {
		text := normalized(query)
		assert.True(t, strings.HasPrefix(text, "SET DEADLOCK_PRIORITY -10;"))
		assert.Contains(t, text, "IF SERVERPROPERTY('EngineEdition') NOT IN (2,3,4,5,8) BEGIN")
	}
}

func TestTableMetadataQueryTextFetchesCapPlusOne(t *testing.T) {
	body := normalized(cteBody(t, getSQLServerTableMetadataQuery(), "schema_tables"))
	top := strings.Index(body, "SELECT TOP (@maxTables + 1)")
	order := strings.Index(body, "ORDER BY s.schema_name, t.table_name")
	require.GreaterOrEqual(t, top, 0)
	assert.Greater(t, order, top, "the cap must come with the ordering in the same SELECT")
}

func TestTableMetadataQueryTextOrdersFinalSelect(t *testing.T) {
	query := normalized(getSQLServerTableMetadataQuery())
	final := query[strings.LastIndex(query, "FROM schema_tables st"):]
	assert.True(t, strings.HasSuffix(final, "ORDER BY st.schema_name, st.table_name;"), final)
}

func TestTableMetadataQueryTextCountsPartitionsPerTable(t *testing.T) {
	query := normalized(getSQLServerTableMetadataQuery())
	assert.Contains(t, query, "(SELECT COUNT(*) FROM sys.partitions WHERE object_id = st.table_id AND index_id IN (0, 1)) AS partition_count")
	assert.NotContains(t, query, "partition_counts")
}

func TestTableMetadataQueryTextKeepsOrderedForeignKeyAggregation(t *testing.T) {
	query := normalized(getSQLServerTableMetadataQuery())
	assert.Equal(t, 2, strings.Count(query, "WITHIN GROUP (ORDER BY FKC.constraint_column_id)"))
	assert.Contains(t, query, "AS referenced_schema")
}

func TestViewMetadataQueryTextFetchesCapPlusOne(t *testing.T) {
	body := normalized(cteBody(t, getSQLServerViewMetadataQuery(), "schema_views"))
	top := strings.Index(body, "SELECT TOP (@maxViews + 1)")
	order := strings.Index(body, "ORDER BY s.schema_name, v.view_name")
	require.GreaterOrEqual(t, top, 0)
	assert.Greater(t, order, top)
}

func TestViewMetadataQueryTextOrdersFinalSelect(t *testing.T) {
	query := normalized(getSQLServerViewMetadataQuery())
	final := query[strings.LastIndex(query, "FROM schema_views sv"):]
	assert.True(t, strings.HasSuffix(final, "ORDER BY sv.schema_name, sv.view_name;"), final)
}

func TestViewMetadataQueryTextFormatsDatesWithServerOffset(t *testing.T) {
	query := normalized(getSQLServerViewMetadataQuery())
	for _, col := range []string{"create_date", "modify_date"} {
		assert.Contains(t, query, "CONVERT(NVARCHAR(34), TODATETIMEOFFSET(v."+col+", DATEPART(TZOFFSET, SYSDATETIMEOFFSET())), 126) AS "+col)
	}
}

// Definitions can be large, so they are read only for the views the cap selected.
func TestViewMetadataQueryTextReadsDefinitionsAfterTheCap(t *testing.T) {
	query := getSQLServerViewMetadataQuery()
	assert.NotContains(t, normalized(cteBody(t, query, "views")), "sys.sql_modules")
	assert.NotContains(t, normalized(cteBody(t, query, "schema_views")), "sys.sql_modules")
	text := normalized(query)
	top := strings.Index(text, "TOP (@maxViews + 1)")
	modules := strings.Index(text, "sys.sql_modules")
	require.GreaterOrEqual(t, top, 0)
	require.GreaterOrEqual(t, modules, 0)
	assert.Greater(t, modules, top)
	assert.NotContains(t, query, "view_definitions AS (")
	assert.Contains(t, finalSelect(t, query), "FROM sys.sql_modules m WHERE m.object_id = sv.view_id")
}

func columnsSubselect(t *testing.T, query string) string {
	t.Helper()
	text := normalized(query)
	start := strings.Index(text, "SELECT c.name, t.name AS data_type,")
	require.GreaterOrEqual(t, start, 0)
	end := strings.Index(text[start:], "FOR JSON PATH")
	require.GreaterOrEqual(t, end, 0)
	return text[start : start+end]
}

// Sizes are only meaningful for some types; NULL makes FOR JSON PATH leave the key out. The
// test is on the base system type so a column of an alias type keeps its sizes.
func TestMetadataQueryTextEmitsSizesOnlyForRelevantTypes(t *testing.T) {
	for name, query := range map[string]string{
		"table": getSQLServerTableMetadataQuery(),
		"view":  getSQLServerViewMetadataQuery(),
	} {
		t.Run(name, func(t *testing.T) {
			cols := columnsSubselect(t, query)
			assert.Contains(t, cols, "CASE WHEN TYPE_NAME(c.system_type_id) IN ('binary', 'char', 'nchar', 'nvarchar', 'varbinary', 'varchar') THEN c.max_length END AS max_length")
			assert.Contains(t, cols, "CASE WHEN TYPE_NAME(c.system_type_id) IN ('decimal', 'numeric') THEN c.precision END AS precision")
			assert.Contains(t, cols, "CASE WHEN TYPE_NAME(c.system_type_id) IN ('datetime2', 'datetimeoffset', 'decimal', 'numeric', 'time') THEN c.scale END AS scale")
			assert.NotContains(t, cols, "c.max_length, c.precision, c.scale")
			assert.NotContains(t, cols, "t.name IN")
			assert.Contains(t, cols, "t.name AS data_type")
			assert.Contains(t, cols, "ORDER BY c.column_id")
		})
	}
}
