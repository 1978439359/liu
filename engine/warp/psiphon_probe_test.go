package warp

import "testing"

func TestSessionPsiphonSocksAccessor(t *testing.T) {
	var nilSess *Session
	if got := nilSess.PsiphonSocks(); got != "" {
		t.Fatalf("nil session PsiphonSocks=%q, want empty", got)
	}
	if got := (&Session{}).PsiphonSocks(); got != "" {
		t.Fatalf("empty session PsiphonSocks=%q, want empty", got)
	}
	ex := &psiphonExit{}
	ex.socksPort.Store(41234)
	s := &Session{psiphon: ex}
	if got := s.PsiphonSocks(); got != "127.0.0.1:41234" {
		t.Fatalf("PsiphonSocks=%q, want 127.0.0.1:41234", got)
	}
}
