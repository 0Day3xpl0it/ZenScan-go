package scan

import (
	"context"
	"net"
	"testing"
	"time"
)

// A refused connection should be reported at once, not after Windows has retried for ~2 s.
func TestRefusedConnectIsQuickOnWindows(t *testing.T) {
	if delayedRefusals() {
		t.Skip("this Windows will not turn the retries off")
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := l.Addr().String()
	l.Close() // nothing listens there now

	start := time.Now()
	_, err = dialContext(context.Background(), "tcp", address, 5*time.Second)
	if !isRefused(err) {
		t.Fatalf("expected a refusal, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("refusal took %v", elapsed)
	}
}
