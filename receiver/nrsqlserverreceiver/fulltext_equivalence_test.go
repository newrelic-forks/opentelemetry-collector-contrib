// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package nrsqlserverreceiver

import (
	"fmt"
	"math/rand/v2"
	"regexp"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/newrelic-forks/opentelemetry-collector-contrib/internal/nrcommon/sqlcomments"
	"github.com/newrelic-forks/opentelemetry-collector-contrib/internal/nrcommon/sqlnormalizer"
	"github.com/stretchr/testify/require"
)

var tagKeys = []string{"nr_service_guid"}

// unitLen is the length of s in UTF-16 code units, which is what SQL Server counts in SUBSTRING and in the
// statement offsets (two bytes per unit).
func unitLen(s string) int { return len(utf16.Encode([]rune(s))) }

// sqlRow is what the templates return for one statement after offset 0, computed from the batch text the way
// the SQL does it, in UTF-16 code units.
type sqlRow struct {
	statement, head, prefix string
	endOffset               int
}

// declarationEnd mirrors the templates: the 1-based position of the first ) that is not followed by , or ) in a
// text that starts with a parameter declaration list, and 0 otherwise.
func declarationEnd(batch string) int {
	if !strings.HasPrefix(batch, "(@") {
		return 0
	}
	loc := declarationEndPattern.FindStringIndex(batch)
	if loc == nil {
		return 0
	}
	return unitLen(batch[:loc[0]]) + 1
}

var declarationEndPattern = regexp.MustCompile(`\)[^,)]`)

func rowAfterOffsetZero(batch string, startUnit, endUnit int) sqlRow {
	u := utf16.Encode([]rune(batch))
	headStart := 0
	if d := declarationEnd(batch); d > fullQueryTextHeadChars {
		headStart = d
	}
	return sqlRow{
		statement: string(utf16.Decode(u[startUnit : endUnit+1])),
		head:      string(utf16.Decode(u[headStart:min(len(u), headStart+fullQueryTextHeadChars)])),
		prefix:    string(utf16.Decode(u[max(0, startUnit-fullQueryTextPrefixChars):startUnit])),
		endOffset: (endUnit - startUnit) * 2,
	}
}

type statementResult struct {
	fullText, hash, tags string
}

// wholeBatch is what the receiver produced when the SQL returned the whole batch for the statement.
func wholeBatch(t *testing.T, obf *obfuscator, batch string, startUnit, endUnit int) statementResult {
	t.Helper()
	out, err := obf.obfuscateFullSQLString(batch, startUnit*2, endUnit*2)
	require.NoError(t, err)
	_, hash := sqlnormalizer.NormalizeSQLAndHash(out)
	return statementResult{out, hash, sqlcomments.ExtractAndFilterComments(commentSourceText(batch, "", startUnit*2), tagKeys)}
}

// afterOffsetZero is what the receiver produces from the row of a statement after offset 0.
func afterOffsetZero(t *testing.T, obf *obfuscator, r sqlRow) statementResult {
	t.Helper()
	out, err := obf.obfuscateFullSQLString(r.statement, 0, r.endOffset)
	require.NoError(t, err)
	full := withBlockCommentPlaceholder(out, r.prefix)
	_, hash := sqlnormalizer.NormalizeSQLAndHash(full)
	return statementResult{full, hash, sqlcomments.ExtractAndFilterComments(commentSourceText(r.statement, r.head, 0), tagKeys)}
}

// paramList is the parameter declaration list of a prepared statement with n parameters.
func paramList(n int) string {
	var b strings.Builder
	b.WriteString("(")
	for i := range n {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, "@P%d nvarchar(4000)", i)
	}
	b.WriteString(")")
	return b.String()
}

// TestStatementRowMatchesWholeBatch builds many batches of different shapes and compares, for every statement
// in them, the result of the statement row with the result of the whole batch.
func TestStatementRowMatchesWholeBatch(t *testing.T) {
	statements := []string{
		"SELECT a, b FROM orders WHERE id = 42",
		"INSERT INTO t (a, b) VALUES (1, 'x')",
		"UPDATE t SET c = 'it''s' WHERE id = 3",
		"SELECT N'日本語のテキスト' FROM t WHERE c = N'値'",
		"SELECT N'😀 emoji' FROM t WHERE id = 9",
		"SELECT '/* not a comment */' FROM t",
		"DELETE FROM t WHERE created < '2020-01-01'",
		"SELECT COUNT(*) FROM t1 JOIN t2 ON t1.id = t2.id\r\nWHERE t1.x > 10",
	}
	separators := []string{"; ", ";\n", " ", "\r\n", ";\r\n\t", ""}
	rnd := rand.New(rand.NewPCG(1, 2))
	obf := newObfuscator()

	for n := range 300 {
		var b strings.Builder
		hasDeclarations := rnd.IntN(4) == 0
		declUnits := 0
		if hasDeclarations {
			decl := paramList([]int{3, 150, 600, 1500}[rnd.IntN(4)])
			declUnits = unitLen(decl)
			b.WriteString(decl)
		}
		if comments := rnd.IntN(3); comments > 0 {
			for c := range comments {
				filler := ""
				if rnd.IntN(5) == 0 {
					filler = ",filler=" + strings.Repeat("f", rnd.IntN(6000))
				}
				fmt.Fprintf(&b, "/* nr_service_guid=GUID-%d-%d%s */%s", n, c, filler, separators[rnd.IntN(len(separators))])
			}
		}
		// the declaration list is skipped when it is longer than the head
		leadingUnits := unitLen(b.String())
		if declUnits > fullQueryTextHeadChars {
			leadingUnits -= declUnits
		}

		type position struct{ start, end int }
		var positions []position
		for range 1 + rnd.IntN(5) {
			if rnd.IntN(3) == 0 {
				switch rnd.IntN(3) {
				case 0:
					fmt.Fprintf(&b, "/* note %d */%s", n, separators[rnd.IntN(len(separators))])
				case 1:
					fmt.Fprintf(&b, "/* %s */ ", strings.Repeat("c", rnd.IntN(3000)))
				default:
					fmt.Fprintf(&b, "SELECT '%s'; ", strings.Repeat("y", rnd.IntN(2000)))
				}
			}
			stmt := statements[rnd.IntN(len(statements))]
			start := unitLen(b.String())
			b.WriteString(stmt)
			positions = append(positions, position{start, start + unitLen(stmt) - 1})
			b.WriteString(separators[rnd.IntN(len(separators))])
		}
		batch := b.String()

		for i, p := range positions {
			name := fmt.Sprintf("batch %d statement %d", n, i)
			whole := wholeBatch(t, obf, batch, p.start, p.end)
			if p.start == 0 {
				// the templates return the whole batch, with the offsets as they are, for a statement at offset 0
				continue
			}
			row := afterOffsetZero(t, obf, rowAfterOffsetZero(batch, p.start, p.end))

			require.Equal(t, whole.hash, row.hash, name+": the hash")
			if row.fullText != whole.fullText {
				require.Equal(t, blockCommentPlaceholder+row.fullText, whole.fullText, name+": the text differs only by the placeholder")
			}
			if leadingUnits <= fullQueryTextHeadChars {
				require.Equal(t, whole.tags, row.tags, name+": the tags")
			}
		}
	}
}

// TestHeadBoundaries covers the tags read from the head, and where the head limit stops them.
func TestHeadBoundaries(t *testing.T) {
	const statement = "SELECT a FROM t WHERE id = 5"
	tag := func(guid string) string { return "/* nr_service_guid=" + guid + " */" }
	straddlePrefix := "/* nr_service_guid=E "
	straddling := straddlePrefix + strings.Repeat("p", fullQueryTextHeadChars-1-len(straddlePrefix)) + "😀 */"
	commentOfUnits := func(units int) string {
		c := "/* nr_service_guid=B"
		return c + strings.Repeat("z", units-len(c)-len(" */")) + " */"
	}

	for name, tc := range map[string]struct {
		leading string
		want    string
	}{
		"a tag comment":                           {tag("A"), "nr_service_guid=A"},
		"a tag comment after whitespace":          {"\r\n  " + tag("A"), "nr_service_guid=A"},
		"declarations and a tag comment":          {"(@p1 int,@p2 decimal(18,2))" + tag("A"), "nr_service_guid=A"},
		"two comments":                            {"/* app=x */ " + tag("A"), "nr_service_guid=A"},
		"a comment that ends at the head limit":   {commentOfUnits(fullQueryTextHeadChars), "nr_service_guid=B" + strings.Repeat("z", fullQueryTextHeadChars-len("/* nr_service_guid=B")-len(" */"))},
		"a comment one unit beyond the head":      {commentOfUnits(fullQueryTextHeadChars + 1), ""},
		"a comment far beyond the head":           {commentOfUnits(3 * fullQueryTextHeadChars), ""},
		"60 parameters, which fit":                {paramList(60) + tag("A"), "nr_service_guid=A"},
		"300 parameters, the head starts after":   {paramList(300) + tag("A"), "nr_service_guid=A"},
		"1000 parameters, the head starts after":  {paramList(1000) + tag("A"), "nr_service_guid=A"},
		"2100 parameters and two comments":        {paramList(2100) + "/* app=x */ " + tag("A"), "nr_service_guid=A"},
		"300 parameters and no comment":           {paramList(300) + " SELECT 1", ""},
		"300 parameters, an output parameter":     {strings.Replace(paramList(300), "@P3 nvarchar(4000)", "@P3 nvarchar(50) OUTPUT", 1) + tag("A"), ""},
		"declarations with sizes and a scale":     {"(@p1 decimal(18,2),@p2 varchar(max),@p3 nvarchar(50))" + tag("A"), "nr_service_guid=A"},
		"a short list with an output parameter":   {"(@p1 nvarchar(50) OUTPUT,@p2 int)" + tag("A"), "nr_service_guid=A"},
		"a head cut inside the declaration":       {"(@p1 int,@p2 var", ""},
		"a comment that is not at the start":      {"SELECT 1 " + tag("A"), ""},
		"a head cut inside a comment":             {tag("A")[:12], ""},
		"a head cut between a surrogate pair":     {straddling, ""},
		"no comment":                              {"SELECT 1; ", ""},
		"a comment after a statement is not read": {"SELECT 1; " + tag("A"), ""},
	} {
		t.Run(name, func(t *testing.T) {
			batch := tc.leading + " SELECT 1; " + statement
			start := unitLen(batch) - unitLen(statement)
			row := rowAfterOffsetZero(batch, start, unitLen(batch)-1)
			require.LessOrEqual(t, unitLen(row.head), fullQueryTextHeadChars)
			require.Equal(t, tc.want, sqlcomments.ExtractAndFilterComments(commentSourceText(row.statement, row.head, 0), tagKeys))
		})
	}
}

// TestPrefixBoundaries covers the placeholder rule at the edges of the prefix.
func TestPrefixBoundaries(t *testing.T) {
	for name, tc := range map[string]struct {
		before string
		want   bool
	}{
		"a comment and a space":                        {"/* a */ ", true},
		"a comment, then newlines and tabs":            {"/* a */\r\n\t\r\n", true},
		"a comment, then a no-break space":             {"/* a */ ", true},
		"a comment, then 255 spaces":                   {"/* a */" + strings.Repeat(" ", fullQueryTextPrefixChars-3), true},
		"a comment, then more spaces than the prefix":  {"/* a */" + strings.Repeat(" ", fullQueryTextPrefixChars+10), false},
		"a long comment":                               {"/* " + strings.Repeat("c", 100000) + " */ ", true},
		"a line comment after the comment":             {"/* a */ -- note\n", true},
		"a line comment that ends in a star and slash": {"SELECT 1; -- see */\n", false},
		"a comment and a semicolon":                    {"/* a */; ", true},
		"a string that ends in a star and slash":       {"SELECT '*/' ", false},
		"a statement that ends in a semicolon":         {"SELECT 1; ", false},
		"an unterminated comment":                      {"/* a ", false},
		"two comments":                                 {"/* a */ /* b */ ", true},
		"text with a comment in a procedure":           {"CREATE PROCEDURE p AS BEGIN /* a */ ", true},
		"nothing":                                      {"", false},
	} {
		t.Run(name, func(t *testing.T) {
			batch := tc.before + "SELECT a FROM t WHERE id = 5"
			start := unitLen(tc.before)
			end := unitLen(batch) - 1
			obf := newObfuscator()
			whole := wholeBatch(t, obf, batch, start, end)
			row := afterOffsetZero(t, obf, rowAfterOffsetZero(batch, start, end))
			require.Equal(t, whole.hash, row.hash, "the hash never depends on the placeholder")
			require.Equal(t, tc.want, strings.HasPrefix(row.fullText, blockCommentPlaceholder))
		})
	}
}

// TestLargeStatementAfterOffsetZero checks that a statement that is itself very large, after a large leading
// part of the batch, gives the same hash as the whole batch and a head bounded by the limit.
func TestLargeStatementAfterOffsetZero(t *testing.T) {
	var values strings.Builder
	values.WriteString("INSERT INTO t (a, b) VALUES ")
	for i := range 20000 {
		if i > 0 {
			values.WriteString(", ")
		}
		fmt.Fprintf(&values, "(%d, 'row %d')", i, i)
	}
	batch := "/* nr_service_guid=BIG */ SELECT 1; " + strings.Repeat("-- pad\n", 20000) + values.String() + "; SELECT 2"
	start := unitLen(batch) - unitLen(values.String()) - unitLen("; SELECT 2")
	end := start + unitLen(values.String()) - 1
	obf := newObfuscator()

	whole := wholeBatch(t, obf, batch, start, end)
	rowSQL := rowAfterOffsetZero(batch, start, end)
	row := afterOffsetZero(t, obf, rowSQL)

	require.Equal(t, whole.hash, row.hash)
	require.Equal(t, "nr_service_guid=BIG", row.tags)
	require.LessOrEqual(t, unitLen(rowSQL.head), fullQueryTextHeadChars)
	require.LessOrEqual(t, unitLen(rowSQL.prefix), fullQueryTextPrefixChars)
	require.Equal(t, values.String(), rowSQL.statement)
}

// TestRowWithoutBatchColumns checks the receiver against rows that carry no head or prefix, which is what a
// query returns when full text is not collected or for a statement at offset 0.
func TestRowWithoutBatchColumns(t *testing.T) {
	obf := newObfuscator()
	for name, row := range map[string]sqlRow{
		"no head and no prefix": {statement: "SELECT a FROM t WHERE id = 5", endOffset: 54},
		"an empty statement":    {statement: "", endOffset: 0},
	} {
		t.Run(name, func(t *testing.T) {
			require.NotPanics(t, func() {
				got, err := obf.obfuscateFullSQLString(row.statement, 0, row.endOffset)
				require.NoError(t, err)
				_ = withBlockCommentPlaceholder(got, row.prefix)
				_ = commentSourceText(row.statement, row.head, 0)
			})
		})
	}
}
