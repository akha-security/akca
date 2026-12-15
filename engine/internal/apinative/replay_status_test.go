package apinative

import (
	"context"
	"github.com/akha-security/akca/engine/internal/httpclient"
	"testing"
)

type statusDoer int

func (s statusDoer) Do(context.Context, string, string, []byte, map[string]string) (httpclient.RequestResponse, error) {
	return httpclient.RequestResponse{Response: httpclient.ResponseRecord{StatusCode: int(s)}}, nil
}
func TestReplaySuccessRequiresSuccessfulHTTPStatus(t *testing.T) {
	for _, status := range []int{200, 204, 302, 401, 403, 429, 500} {
		s := ReplayReadOnly(context.Background(), Inventory{Operations: []Operation{{ID: "fixture", Method: "GET", Path: "/fixture"}}}, "https://a.test", statusDoer(status))
		ok := status >= 200 && status < 300
		if (s.Succeeded == 1) != ok || (s.Validate() == nil) != ok || s.TransportCompleted != 1 {
			t.Fatalf("HTTP %d: %+v", status, s)
		}
	}
}
