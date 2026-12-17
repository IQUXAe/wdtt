package proto

import "testing"

func TestHelloRoundTrip(t *testing.T) {
	sessionID := "session_0123456789abcdef"
	worker := Worker{Slot: 7, Attempt: 42}

	raw, err := FormatHello(sessionID, worker)
	if err != nil {
		t.Fatalf("FormatHello: %v", err)
	}
	gotSession, gotWorker, ok := ParseHello(raw)
	if !ok {
		t.Fatalf("ParseHello(%q) returned false", raw)
	}
	if gotSession != sessionID || gotWorker != worker {
		t.Fatalf("ParseHello = (%q, %+v), want (%q, %+v)", gotSession, gotWorker, sessionID, worker)
	}
}

func TestHelloRejectsInvalidInputs(t *testing.T) {
	if _, err := FormatHello("short", Worker{Slot: 1, Attempt: 1}); err == nil {
		t.Fatal("FormatHello accepted short session ID")
	}
	if _, err := FormatHello("session_0123456789abcdef", Worker{Slot: 0, Attempt: 1}); err == nil {
		t.Fatal("FormatHello accepted zero slot")
	}
	if _, err := FormatHello("session_0123456789abcdef", Worker{Slot: 1, Attempt: 0}); err == nil {
		t.Fatal("FormatHello accepted zero attempt")
	}
	if _, err := FormatHello("bad:colon:0123456789", Worker{Slot: 1, Attempt: 1}); err == nil {
		t.Fatal("FormatHello accepted colon in session ID")
	}

	for _, raw := range [][]byte{
		nil,
		[]byte("GETCONF:9000|dev|pass"),
		[]byte("H1:short:W1:1:1"),
		[]byte("H1:session_0123456789abcdef:W1:0:1"),
		[]byte("H1:session_0123456789abcdef:W1:1:0"),
		[]byte("H1:session_0123456789abcdef:bad"),
	} {
		if _, _, ok := ParseHello(raw); ok {
			t.Fatalf("ParseHello(%q) accepted invalid hello", raw)
		}
	}

	if got := NormalizeSessionID("  session_0123456789abcdef  "); got != "session_0123456789abcdef" {
		t.Fatalf("NormalizeSessionID = %q", got)
	}
	if got := NormalizeSessionID("short"); got != "" {
		t.Fatalf("NormalizeSessionID(short) = %q, want empty", got)
	}
}
