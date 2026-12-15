package report

import "strings"

// markdownCodeBlock wraps untrusted evidence in a fenced code block. The fence
// is always longer than any backtick run inside the body, so a captured
// response containing ``` cannot terminate the block and be rendered as
// Markdown.
func markdownCodeBlock(lang, body string) string {
	longest, run := 0, 0
	for _, r := range body {
		if r == '`' {
			run++
			if run > longest {
				longest = run
			}
			continue
		}
		run = 0
	}
	fence := strings.Repeat("`", max(3, longest+1))
	return fence + lang + "\n" + body + "\n" + fence + "\n\n"
}
