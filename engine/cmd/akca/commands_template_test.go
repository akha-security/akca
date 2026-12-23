package main

import (
	"testing"

	"github.com/akha-security/akca/engine/internal/report"
)

func TestNormalizeTemplate(t *testing.T) {
	cases := []struct {
		in   string
		want report.TemplateKind
		ok   bool
	}{
		{"", report.TemplateInternal, true},
		{"internal", report.TemplateInternal, true},
		{"hackerone", report.TemplateHackerOne, true},
		{"h1", report.TemplateHackerOne, true},
		{"bugcrowd", report.TemplateBugcrowd, true},
		{"bc", report.TemplateBugcrowd, true},
		{"executive", report.TemplateExecutive, true},
		{"exec", report.TemplateExecutive, true},
		{"appendix", report.TemplateAppendix, true},
		{"unknown_tpl", "", false},
	}
	for _, tc := range cases {
		got, err := normalizeTemplate(tc.in)
		if tc.ok && err != nil {
			t.Fatalf("normalizeTemplate(%q) unexpected error: %v", tc.in, err)
		}
		if !tc.ok && err == nil {
			t.Fatalf("normalizeTemplate(%q) expected error", tc.in)
		}
		if tc.ok && got != tc.want {
			t.Fatalf("normalizeTemplate(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
