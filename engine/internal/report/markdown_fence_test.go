package report

import (
	"strings"
	"testing"
)

func TestMarkdownCodeBlockCannotBeClosedByEvidence(t *testing.T) {
	body := "before\n```\n# injected heading\n````\nafter"
	got := markdownCodeBlock("http", body)
	fence := strings.SplitN(got, "http", 2)[0]
	if len(fence) < 5 {
		t.Fatalf("fence %q must be longer than the longest backtick run in the body", fence)
	}
	if !strings.HasSuffix(got, "\n"+fence+"\n\n") {
		t.Fatalf("block is not closed with the same fence: %q", got)
	}
	if strings.Count(got, fence) != 2 {
		t.Fatalf("evidence must not contain the fence: %q", got)
	}
}

func TestMarkdownCodeBlockPlainBody(t *testing.T) {
	if got, want := markdownCodeBlock("", "x"), "```\nx\n```\n\n"; got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}
