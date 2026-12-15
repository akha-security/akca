package cronexpr

import (
	"testing"
	"time"
)

func mustParse(t *testing.T, expr string) *Schedule {
	t.Helper()
	schedule, err := Parse(expr)
	if err != nil {
		t.Fatalf("Parse(%q): %v", expr, err)
	}
	return schedule
}

func TestNextHonorsMinuteHourFields(t *testing.T) {
	after := time.Date(2026, 12, 7, 10, 17, 0, 0, time.UTC)
	if got := mustParse(t, "0 * * * *").Next(after); !got.Equal(time.Date(2026, 12, 7, 11, 0, 0, 0, time.UTC)) {
		t.Fatalf("hourly next = %s", got)
	}
	if got := mustParse(t, "0 */6 * * *").Next(after); !got.Equal(time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)) {
		t.Fatalf("six-hourly next = %s", got)
	}
	if got := mustParse(t, "30 2 * * *").Next(after); !got.Equal(time.Date(2026, 12, 8, 2, 30, 0, 0, time.UTC)) {
		t.Fatalf("daily next = %s", got)
	}
}

func TestNextHonorsWeekday(t *testing.T) {
	// 2026-12-07 is a Monday.
	after := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	got := mustParse(t, "0 9 * * 1").Next(after)
	if !got.Equal(time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)) {
		t.Fatalf("monday next = %s", got)
	}
}

func TestNextHonorsMonthAndDay(t *testing.T) {
	after := time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)
	got := mustParse(t, "0 0 1 1 *").Next(after)
	if !got.Equal(time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("yearly next = %s", got)
	}
}

func TestDayOfMonthAndWeekUseOrSemantics(t *testing.T) {
	// 2026-12-13 is a Sunday; the 15th is a Tuesday. Either must match when
	// both fields are restricted.
	after := time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)
	got := mustParse(t, "0 0 15 * 0").Next(after)
	if !got.Equal(time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("dom/dow next = %s", got)
	}
}

func TestParseRejectsInvalidExpressions(t *testing.T) {
	for _, expr := range []string{
		"", "* * * *", "60 * * * *", "* 24 * * *", "* * 0 * *", "* * * 13 *",
		"* * * * 8", "*/0 * * * *", "5-1 * * * *", "@sometimes", "a * * * *",
	} {
		if _, err := Parse(expr); err == nil {
			t.Fatalf("Parse(%q) unexpectedly succeeded", expr)
		}
	}
}

func TestMacros(t *testing.T) {
	after := time.Date(2026, 12, 7, 10, 17, 0, 0, time.UTC)
	if got := mustParse(t, "@hourly").Next(after); !got.Equal(time.Date(2026, 12, 7, 11, 0, 0, 0, time.UTC)) {
		t.Fatalf("@hourly next = %s", got)
	}
}
