// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package oracledbreceiver

import (
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCDBTemplatesConstrainEveryBaseViewByContainer(t *testing.T) {
	ref := regexp.MustCompile(`(?:FROM|JOIN)\s+CDB_[A-Z_]+\s+(\w+)`)
	for name, tmpl := range map[string]string{"table": oracleTableMetadataCDBSQL, "view": oracleViewMetadataCDBSQL} {
		t.Run(name, func(t *testing.T) {
			matches := ref.FindAllStringSubmatch(tmpl, -1)
			require.NotEmpty(t, matches)
			seen := map[string]struct{}{}
			for _, m := range matches {
				alias := m[1]
				_, dup := seen[alias]
				assert.False(t, dup, "alias %s is used twice, so the check below would be ambiguous", alias)
				seen[alias] = struct{}{}
				assert.Contains(t, tmpl, alias+".CON_ID = "+metadataConIDPlaceholder, "every CDB_* reference needs its container predicate: %s", alias)
			}
		})
	}
}

func TestCDBTemplatesOrderByContainerFirst(t *testing.T) {
	assert.Contains(t, oracleTableMetadataCDBSQL, "ORDER BY t.CON_ID, t.OWNER, t.TABLE_NAME")
	assert.Contains(t, oracleViewMetadataCDBSQL, "ORDER BY v.CON_ID, v.OWNER, v.VIEW_NAME")
}

func TestTemplatesKeepOneBindForTheCap(t *testing.T) {
	for name, tmpl := range map[string]string{
		"table DBA": oracleTableMetadataSQL, "table CDB": oracleTableMetadataCDBSQL,
		"view DBA": oracleViewMetadataSQL, "view CDB": oracleViewMetadataCDBSQL,
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, 1, strings.Count(tmpl, ":1"))
			assert.Contains(t, tmpl, "FETCH FIRST :1 ROWS ONLY")
			assert.NotContains(t, tmpl, "ROW_NUMBER")
		})
	}
}

// The cap is applied to the table list first, so the aggregates only read the chosen tables.
func TestTemplatesBoundAggregateWorkToTheChosenTables(t *testing.T) {
	tests := []struct {
		name        string
		tmpl        string
		minJoins    int
		listingFrom string
	}{
		{name: "table DBA", tmpl: oracleTableMetadataSQL, minJoins: 5, listingFrom: "FROM selected t"},
		{name: "table CDB", tmpl: oracleTableMetadataCDBSQL, minJoins: 5, listingFrom: "FROM selected t"},
		{name: "view DBA", tmpl: oracleViewMetadataSQL, minJoins: 1, listingFrom: "FROM selected v"},
		{name: "view CDB", tmpl: oracleViewMetadataCDBSQL, minJoins: 1, listingFrom: "FROM selected v"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.True(t, strings.HasPrefix(strings.TrimPrefix(tc.tmpl, "/* otel-collector */\n"), "WITH selected AS ("))
			assert.GreaterOrEqual(t, strings.Count(tc.tmpl, "JOIN selected "), tc.minJoins)
			assert.Contains(t, tc.tmpl, tc.listingFrom)
			assert.Equal(t, 1, strings.Count(tc.tmpl, "ORACLE_MAINTAINED"), "the schema filter lives only in the capped listing")
		})
	}
}

// An index can belong to a different schema than its table; the index list has to
// follow the table owner, not the index owner.
func TestTableTemplatesFollowIndexOwnership(t *testing.T) {
	for name, tmpl := range map[string]string{"DBA": oracleTableMetadataSQL, "CDB": oracleTableMetadataCDBSQL} {
		t.Run(name, func(t *testing.T) {
			assert.Contains(t, tmpl, "ic.TABLE_OWNER AS OWNER")
			assert.Contains(t, tmpl, "GROUP BY ic.TABLE_OWNER, ic.TABLE_NAME, ic.INDEX_OWNER, ic.INDEX_NAME")
		})
	}
}

func TestNonCDBTemplatesFillNamespace(t *testing.T) {
	for name, tmpl := range map[string]string{"table": oracleTableMetadataSQL, "view": oracleViewMetadataSQL} {
		t.Run(name, func(t *testing.T) {
			assert.NotContains(t, tmpl, "'' AS DB_NAMESPACE")
			assert.Contains(t, tmpl, "SYS_CONTEXT('USERENV', 'CON_ID')")
		})
	}
}

func TestMetadataSQLSubstitutesContainerID(t *testing.T) {
	got := metadataSQL(oracleTableMetadataCDBSQL, metadataContainer{id: 3})
	assert.NotContains(t, got, metadataConIDPlaceholder)
	assert.Contains(t, got, "t.CON_ID = 3")
	assert.Equal(t, oracleTableMetadataSQL, metadataSQL(oracleTableMetadataSQL, metadataContainer{id: 3}))
}

// callsOf returns the text of each balanced call "<name>(...)" in sql.
func callsOf(sql, name string) []string {
	var out []string
	for from := 0; ; {
		i := strings.Index(sql[from:], name+"(")
		if i < 0 {
			return out
		}
		start := from + i
		depth := 0
		end := start
		for j := start + len(name); j < len(sql); j++ {
			if sql[j] == '(' {
				depth++
			} else if sql[j] == ')' {
				depth--
				if depth == 0 {
					end = j + 1
					break
				}
			}
		}
		out = append(out, sql[start:end])
		from = end
	}
}

// JSON built by the queries defaults to VARCHAR2(4000), which a table with many columns or
// indexes overflows (ORA-40478); LISTAGG overflows at 4000 bytes (ORA-01489).
func TestTemplatesAvoidFourThousandByteLimits(t *testing.T) {
	for name, tmpl := range map[string]string{
		"table DBA": oracleTableMetadataSQL, "table CDB": oracleTableMetadataCDBSQL,
		"view DBA": oracleViewMetadataSQL, "view CDB": oracleViewMetadataCDBSQL,
	} {
		t.Run(name, func(t *testing.T) {
			returningClob := regexp.MustCompile(`RETURNING CLOB\s*\)$`)
			aggs := callsOf(tmpl, "JSON_ARRAYAGG")
			require.NotEmpty(t, aggs)
			for _, c := range aggs {
				assert.Regexp(t, returningClob, c, "JSON_ARRAYAGG needs RETURNING CLOB")
			}
			for _, c := range callsOf(tmpl, "JSON_OBJECT") {
				assert.Regexp(t, returningClob, c, "JSON_OBJECT needs RETURNING CLOB")
			}
			for _, c := range callsOf(tmpl, "LISTAGG") {
				assert.Contains(t, c, "ON OVERFLOW TRUNCATE '...' WITH COUNT", "LISTAGG needs an overflow clause")
			}
		})
	}
}

// A JSON column built with RETURNING CLOB cannot be defaulted with a plain string literal:
// Oracle rejects COALESCE(<CLOB>, '[]') with ORA-00932. The fake client cannot see this, so
// the default must be a CLOB.
func TestTemplatesDefaultJSONWithAClob(t *testing.T) {
	bare := regexp.MustCompile(`COALESCE\([^()]*,\s*'\[\]'\s*\)`)
	for name, tmpl := range map[string]string{
		"table DBA": oracleTableMetadataSQL, "table CDB": oracleTableMetadataCDBSQL,
		"view DBA": oracleViewMetadataSQL, "view CDB": oracleViewMetadataCDBSQL,
	} {
		t.Run(name, func(t *testing.T) {
			assert.NotRegexp(t, bare, tmpl, "default JSON columns with TO_CLOB('[]')")
			assert.Contains(t, tmpl, "TO_CLOB('[]')")
		})
	}
}
