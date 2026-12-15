package verification

import "testing"

func TestRegressionBrowserObservationsAreIndependentAndNotHTTP(t *testing.T) {
	makeObservation := func() Observation {
		return NewBrowserObservation("scan", "xss", "https://example.test/", "q", "query", RoleDOMExecution, 1, "https://example.test/?q=canary", "<html data-akca-xss='executed'></html>")
	}
	a, b := makeObservation(), makeObservation()
	if !a.Valid() || !b.Valid() || a.ID == b.ID || a.RequestID == b.RequestID || a.StatusCode != 0 || !a.BrowserRendered {
		t.Fatal("renderer observations reused identity or invented HTTP status")
	}
	a.StatusCode = 200
	if a.Valid() {
		t.Fatal("browser observation accepted an invented HTTP status")
	}
	b.RequestID = ""
	if b.Valid() {
		t.Fatal("browser observation accepted missing execution identity")
	}
}
