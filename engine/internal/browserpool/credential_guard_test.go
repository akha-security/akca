package browserpool

import "testing"

func TestCrossOriginBrowserHeadersExcludeEveryCredentialClass(t *testing.T) {
	headers := map[string]string{"Authorization": "secret", "Cookie": "sid=secret", "X-Access-Token": "secret", "Proxy-Authorization": "secret", "Accept": "text/html"}
	clean := credentialFreeHeaders(headers)
	if len(clean) != 1 || clean[0]["name"] != "Accept" {
		t.Fatalf("credentials retained: %v", clean)
	}
}
