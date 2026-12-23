package congestion

import (
	"context"
	"testing"
)

func TestUseDeferred(t *testing.T) {
	UseDeferred(context.Background()) // nothing deferred: no-op

	n := 0
	conn := ContextWithDeferred(context.Background(), func() { n++ })
	if n != 0 {
		t.Fatal("ran before UseDeferred")
	}
	// Requests of one connection each have a context derived from it.
	for range 3 {
		ctx, cancel := context.WithCancel(conn)
		UseDeferred(ctx)
		cancel()
	}
	if n != 1 {
		t.Errorf("ran %d times, want 1", n)
	}
}
