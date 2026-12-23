package main

import "testing"

func TestRunProxyCommand_ValidationAndHelp(t *testing.T) {
	if rc := runProxyCommand([]string{"--help"}); rc != 0 {
		t.Fatalf("expected --help to return 0, got %d", rc)
	}
	if rc := runProxyCommand([]string{}); rc != 2 {
		t.Fatalf("expected missing --target to return 2, got %d", rc)
	}
	if rc := runProxyCommand([]string{"--unknown-flag"}); rc != 2 {
		t.Fatalf("expected invalid flag to return 2, got %d", rc)
	}
	if !isLoopbackAddr("127.0.0.1:8081") || !isLoopbackAddr("localhost:8081") || !isLoopbackAddr("[::1]:8081") {
		t.Fatal("expected loopback addresses to be recognized")
	}
	if isLoopbackAddr("0.0.0.0:8081") || isLoopbackAddr("192.168.1.10:8081") {
		t.Fatal("expected non-loopback addresses to be rejected")
	}
}
