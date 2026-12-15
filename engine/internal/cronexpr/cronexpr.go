// Package cronexpr implements the standard five-field cron expression
// grammar used by scheduled scans.
//
// Supported fields are minute, hour, day-of-month, month and day-of-week.
// Each field accepts "*", lists ("1,2,3"), ranges ("1-5"), steps ("*/5",
// "1-10/2") and month/weekday names ("jan", "mon"). A day-of-week value of 7
// is treated as Sunday. When both day-of-month and day-of-week are restricted,
// a date matches when either field matches (Vixie cron semantics).
package cronexpr

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

const (
	minuteBits = 60
	hourBits   = 24
	dayBits    = 32
	monthBits  = 13
	weekBits   = 8
)

var monthNames = map[string]int{
	"jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
	"jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12,
}

var weekNames = map[string]int{
	"sun": 0, "mon": 1, "tue": 2, "wed": 3, "thu": 4, "fri": 5, "sat": 6,
}

// Schedule is a parsed five-field cron expression.
type Schedule struct {
	minute      uint64
	hour        uint64
	dayOfMonth  uint64
	month       uint64
	dayOfWeek   uint64
	domWildcard bool
	dowWildcard bool
}

// Parse validates and compiles a five-field cron expression. Macros such as
// @daily and @hourly are accepted as convenience aliases.
func Parse(expr string) (*Schedule, error) {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return nil, fmt.Errorf("cron expression is required")
	}
	if strings.HasPrefix(expr, "@") {
		expanded, ok := macros[strings.ToLower(expr)]
		if !ok {
			return nil, fmt.Errorf("unknown cron macro %q", expr)
		}
		expr = expanded
	}
	fields := strings.Fields(expr)
	if len(fields) != 5 {
		return nil, fmt.Errorf("cron expression must contain 5 fields, got %d", len(fields))
	}

	minute, _, err := parseField(fields[0], 0, 59, nil)
	if err != nil {
		return nil, fmt.Errorf("minute field: %w", err)
	}
	hour, _, err := parseField(fields[1], 0, 23, nil)
	if err != nil {
		return nil, fmt.Errorf("hour field: %w", err)
	}
	dom, domWildcard, err := parseField(fields[2], 1, 31, nil)
	if err != nil {
		return nil, fmt.Errorf("day-of-month field: %w", err)
	}
	month, _, err := parseField(fields[3], 1, 12, monthNames)
	if err != nil {
		return nil, fmt.Errorf("month field: %w", err)
	}
	dow, dowWildcard, err := parseField(fields[4], 0, 7, weekNames)
	if err != nil {
		return nil, fmt.Errorf("day-of-week field: %w", err)
	}
	if dow&(1<<7) != 0 {
		dow = (dow &^ (1 << 7)) | 1
	}
	if minute == 0 || hour == 0 || dom == 0 || month == 0 || dow == 0 {
		return nil, fmt.Errorf("cron expression matches no values")
	}
	return &Schedule{
		minute: minute, hour: hour, dayOfMonth: dom, month: month, dayOfWeek: dow,
		domWildcard: domWildcard, dowWildcard: dowWildcard,
	}, nil
}

var macros = map[string]string{
	"@yearly":   "0 0 1 1 *",
	"@annually": "0 0 1 1 *",
	"@monthly":  "0 0 1 * *",
	"@weekly":   "0 0 * * 0",
	"@daily":    "0 0 * * *",
	"@midnight": "0 0 * * *",
	"@hourly":   "0 * * * *",
}

func parseField(field string, min, max int, names map[string]int) (uint64, bool, error) {
	field = strings.ToLower(strings.TrimSpace(field))
	if field == "" {
		return 0, false, fmt.Errorf("empty field")
	}
	wildcard := field == "*" || strings.HasPrefix(field, "*/")
	var bits uint64
	for _, part := range strings.Split(field, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			return 0, false, fmt.Errorf("empty list item")
		}
		rangePart, step := part, 1
		if slash := strings.IndexByte(part, '/'); slash >= 0 {
			if slash == 0 || slash == len(part)-1 {
				return 0, false, fmt.Errorf("invalid step %q", part)
			}
			rangePart = part[:slash]
			parsed, err := strconv.Atoi(part[slash+1:])
			if err != nil || parsed <= 0 {
				return 0, false, fmt.Errorf("invalid step %q", part)
			}
			step = parsed
		}
		start, end, err := parseRange(rangePart, min, max, names)
		if err != nil {
			return 0, false, err
		}
		if step > end-start+1 {
			step = end - start + 1
		}
		for value := start; value <= end; value += step {
			bits |= 1 << uint(value)
		}
	}
	return bits, wildcard, nil
}

func parseRange(part string, min, max int, names map[string]int) (int, int, error) {
	if part == "*" {
		return min, max, nil
	}
	start, end := part, part
	if dash := strings.IndexByte(part, '-'); dash >= 0 {
		start, end = part[:dash], part[dash+1:]
	}
	startValue, err := parseValue(start, min, max, names)
	if err != nil {
		return 0, 0, err
	}
	endValue, err := parseValue(end, min, max, names)
	if err != nil {
		return 0, 0, err
	}
	if startValue > endValue {
		return 0, 0, fmt.Errorf("range start %d is greater than end %d", startValue, endValue)
	}
	return startValue, endValue, nil
}

func parseValue(raw string, min, max int, names map[string]int) (int, error) {
	raw = strings.TrimSpace(raw)
	if names != nil {
		if value, ok := names[raw]; ok {
			return value, nil
		}
	}
	value, err := strconv.Atoi(raw)
	if err != nil {
		return 0, fmt.Errorf("invalid value %q", raw)
	}
	if value < min || value > max {
		return 0, fmt.Errorf("value %d out of range %d-%d", value, min, max)
	}
	return value, nil
}

// Next returns the first matching time strictly after t, in UTC. It returns the
// zero time when no match exists within five years (for example "0 0 30 2 *").
func (s *Schedule) Next(t time.Time) time.Time {
	if s == nil {
		return time.Time{}
	}
	candidate := t.UTC().Truncate(time.Minute).Add(time.Minute)
	limit := candidate.AddDate(5, 0, 0)
	for candidate.Before(limit) {
		if s.matches(candidate) {
			return candidate
		}
		candidate = candidate.Add(time.Minute)
	}
	return time.Time{}
}

func (s *Schedule) matches(t time.Time) bool {
	if s.month&(1<<uint(t.Month())) == 0 {
		return false
	}
	if s.dayOfMonth&(1<<uint(t.Day())) == 0 && s.domWildcard {
		return false
	}
	if s.dayOfWeek&(1<<uint(t.Weekday())) == 0 && s.dowWildcard {
		return false
	}
	domMatch := s.dayOfMonth&(1<<uint(t.Day())) != 0
	dowMatch := s.dayOfWeek&(1<<uint(t.Weekday())) != 0
	if !s.domWildcard && !s.dowWildcard {
		if !domMatch && !dowMatch {
			return false
		}
	} else if !domMatch || !dowMatch {
		return false
	}
	return s.hour&(1<<uint(t.Hour())) != 0 && s.minute&(1<<uint(t.Minute())) != 0
}

// Validate reports whether expr is a syntactically valid cron expression.
func Validate(expr string) error {
	_, err := Parse(expr)
	return err
}
