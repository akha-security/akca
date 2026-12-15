package report

import "testing"

func TestSharedCredentialSourceKeepsOnlyMaskedPath(t *testing.T) {
	cases := []struct{ input, key, want string }{
		{"https://user:password@example.test/dir/%41%42%43.js?secret=ignore#fragment", "ABC", "/dir/ABC.js"},
		{"assets/example.mjs", "", "assets/example.mjs"},
		{"https://example.test/", "", ""},
		{"javascript:alert(1)", "", ""},
		{"https://example.test/dir/a%0Ab.js", "", "/dir/ab.js"},
	}
	for _, tc := range cases {
		if got := sharedCredentialSource(tc.input, tc.key); got != tc.want {
			t.Errorf("path projection got %q; want %q", got, tc.want)
		}
	}
}
