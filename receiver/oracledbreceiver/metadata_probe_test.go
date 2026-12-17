// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package oracledbreceiver

import (
	"context"
	"errors"
	"regexp"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var errNoSuchView = errors.New("ORA-00942: table or view does not exist")

func probeSQL(view string) string { return "SELECT 1 FROM " + view + " WHERE ROWNUM = 1" }

func TestMetadataViewListsAreSortedAndPrefixed(t *testing.T) {
	want := []string{
		"CDB_CONSTRAINTS", "CDB_CONS_COLUMNS", "CDB_INDEXES", "CDB_IND_COLUMNS", "CDB_MVIEWS",
		"CDB_PART_KEY_COLUMNS", "CDB_PART_TABLES", "CDB_TABLES", "CDB_TAB_COLUMNS", "CDB_USERS", "CDB_VIEWS",
	}
	got := metadataViewList("CDB_", true, true)
	assert.Len(t, got, 11, "TAB_COLUMNS and USERS are shared by both events")
	assert.ElementsMatch(t, want, got)
	assert.IsIncreasing(t, got)
	assert.Len(t, metadataViewList("DBA_", true, false), 10)
	assert.Equal(t, []string{"DBA_TAB_COLUMNS", "DBA_USERS", "DBA_VIEWS"}, metadataViewList("DBA_", false, true))
	assert.Empty(t, metadataViewList("DBA_", false, false))
}

// Keeps the probe in step with the SQL: a view added to a template without being added to
// the lists fails here.
func TestProbeCoversEveryViewTheTemplatesRead(t *testing.T) {
	re := regexp.MustCompile(`\b(?:DBA|CDB)_[A-Z_]+\b`)
	tests := []struct {
		name   string
		sql    string
		prefix string
		tables bool
		views  bool
	}{
		{name: "table DBA", sql: oracleTableMetadataSQL, prefix: "DBA_", tables: true},
		{name: "table CDB", sql: oracleTableMetadataCDBSQL, prefix: "CDB_", tables: true},
		{name: "view DBA", sql: oracleViewMetadataSQL, prefix: "DBA_", views: true},
		{name: "view CDB", sql: oracleViewMetadataCDBSQL, prefix: "CDB_", views: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			used := map[string]struct{}{}
			for _, m := range re.FindAllString(tc.sql, -1) {
				used[m] = struct{}{}
			}
			var usedList []string
			for name := range used {
				usedList = append(usedList, name)
			}
			assert.ElementsMatch(t, metadataViewList(tc.prefix, tc.tables, tc.views), usedList)
		})
	}
}

func TestProbeNamesEveryMissingView(t *testing.T) {
	p := newScriptedProvider().
		on(probeSQL("CDB_PART_TABLES"), nil, errNoSuchView).
		on(probeSQL("CDB_MVIEWS"), nil, errNoSuchView)
	s, _ := newMetadataScraper(t, p, newFakeClock())
	views := metadataViewList("CDB_", true, true)

	missing := s.probeMetadataViews(t.Context(), views)
	assert.Equal(t, []string{"CDB_MVIEWS", "CDB_PART_TABLES"}, missing)
	assert.Len(t, p.calls(), len(views), "one probe per view")
}

func cdbRootInfo(s *oracleScraper) {
	s.instanceInfo.isCDB = true
	s.instanceInfo.connectedToPDB = false
}

func TestProbePartialGrantDisablesCDBViews(t *testing.T) {
	p := newScriptedProvider().on(probeSQL("CDB_MVIEWS"), nil, errNoSuchView)
	s, observed := newMetadataScraper(t, p, newFakeClock())
	cdbRootInfo(s)

	s.configureMetadataViews(t.Context())
	assert.False(t, s.useCDBTableMetadataViews)
	warns := warnings(observed)
	require.Len(t, warns, 1)
	assert.Equal(t, []any{"CDB_MVIEWS"}, warns[0].ContextMap()["missing_views"])
	assert.Contains(t, warns[0].Message, "README")
}

func TestProbeAllGrantedEnablesCDBViews(t *testing.T) {
	p := newScriptedProvider()
	s, observed := newMetadataScraper(t, p, newFakeClock())
	cdbRootInfo(s)

	s.configureMetadataViews(t.Context())
	assert.True(t, s.useCDBTableMetadataViews)
	assert.Empty(t, warnings(observed))
	assert.NotEmpty(t, p.callsMatching(probeSQL(containersView)), "the container listing view is probed too")
}

func TestProbeOnlyReadsViewsForEnabledEvents(t *testing.T) {
	p := newScriptedProvider()
	s, _ := newMetadataScraper(t, p, newFakeClock())
	cdbRootInfo(s)
	s.logsBuilderConfig.Events.DbServerViewMetadata.Enabled = false
	s.configureMetadataViews(t.Context())
	assert.Empty(t, p.callsMatching("CDB_VIEWS"))
	assert.NotEmpty(t, p.callsMatching("CDB_PART_TABLES"))

	p2 := newScriptedProvider()
	s2, _ := newMetadataScraper(t, p2, newFakeClock())
	cdbRootInfo(s2)
	s2.logsBuilderConfig.Events.DbServerTableMetadata.Enabled = false
	s2.configureMetadataViews(t.Context())
	assert.Empty(t, p2.callsMatching("CDB_PART_TABLES"))
	assert.NotEmpty(t, p2.callsMatching("CDB_VIEWS"))
}

func TestProbeSkippedOnPDBConnection(t *testing.T) {
	p := newScriptedProvider()
	s, _ := newMetadataScraper(t, p, newFakeClock())
	s.instanceInfo.isCDB = true
	s.instanceInfo.connectedToPDB = true

	s.configureMetadataViews(t.Context())
	assert.Empty(t, p.calls())
	assert.False(t, s.useCDBTableMetadataViews)
}

func TestProbeSkippedWhenNoMetadataEventIsEnabled(t *testing.T) {
	p := newScriptedProvider()
	s, _ := newMetadataScraper(t, p, newFakeClock())
	cdbRootInfo(s)
	s.logsBuilderConfig.Events.DbServerTableMetadata.Enabled = false
	s.logsBuilderConfig.Events.DbServerViewMetadata.Enabled = false

	s.configureMetadataViews(t.Context())
	assert.Empty(t, p.calls())
}

func TestProbeRespectsCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	p := newScriptedProvider()
	s, observed := newMetadataScraper(t, p, newFakeClock())
	cdbRootInfo(s)

	s.configureMetadataViews(ctx)
	assert.False(t, s.useCDBTableMetadataViews)
	assert.Empty(t, warnings(observed), "a cancelled start is not a grant problem")
}

// The DBA_* queries read V$CONTAINERS for the database name, so a missing grant on it must be
// named, not reported as a bare ORA-00942.
func TestMissingContainersGrantIsNamedInDBAMode(t *testing.T) {
	p := newScriptedProvider().on(probeSQL(containersView), nil, errNoSuchView)
	s, _ := newMetadataScraper(t, p, newFakeClock())

	err := s.metadataQueryError(t.Context(), tableMetadataKind, metadataContainer{id: 3, name: "FREEPDB1"}, errNoSuchView, time.Minute)
	require.Error(t, err)
	assert.Contains(t, err.Error(), containersView)
	assert.Contains(t, err.Error(), "FREEPDB1")
}
