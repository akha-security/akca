package modules

import "testing"

func TestRegressionXXEParserRequestAuthorization(t *testing.T) {
	for _, method := range []string{"GET", "HEAD", "POST", "PUT", "PATCH"} {
		target := ScanTarget{Method: method}
		if !xxeParserTarget(target, []xxeCarrier{{name: "xml"}}) {
			t.Fatalf("captured XML parser method rejected: %s", method)
		}
	}
	for _, method := range []string{"DELETE", ""} {
		if xxeParserTarget(ScanTarget{Method: method}, []xxeCarrier{{name: "xml"}}) {
			t.Fatalf("unknown/delete method authorized: %s", method)
		}
	}
	for _, method := range []string{"POST", "PUT"} {
		if !xxeParserTarget(ScanTarget{Method: method}, []xxeCarrier{{name: "docx", multipart: true}}) {
			t.Fatalf("multipart upload on %s should be authorized for XXE carriers", method)
		}
	}
	if xxeParserTarget(ScanTarget{Method: "GET"}, []xxeCarrier{{name: "docx", multipart: true}}) {
		t.Fatal("multipart GET request must not be authorized by parser selection")
	}
}
