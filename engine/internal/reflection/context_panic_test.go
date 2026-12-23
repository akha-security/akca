package reflection

import "testing"

func TestCSSAndJSContextPositionsOutOfBoundsDoNotPanic(t *testing.T) {
	cssCases := []struct {
		body string
		pos  int
	}{
		{"", 0},
		{"", 5},
		{"", -3},
		{"/", 10},
		{"*", 10},
		{"/* unclosed *", 100},
		{"/* comment */ /", 100},
		{`"unclosed \`, 100},
		{`'single' /`, 100},
	}
	for _, tc := range cssCases {
		_ = detectCSSQuoteAt(tc.body, tc.pos)
	}

	jsCases := []struct {
		src string
		pos int
	}{
		{"", 0},
		{"", 5},
		{"", -3},
		{"/", 10},
		{"*", 10},
		{"/* unclosed *", 100},
		{"var x = 1; /", 100},
		{"// line comment", 100},
		{`"unclosed \`, 100},
		{"`template ${x}", 100},
	}
	for _, tc := range jsCases {
		_, _ = classifyJSPosition(tc.src, tc.pos)
	}
}
