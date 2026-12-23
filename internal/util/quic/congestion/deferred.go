package congestion

import (
	"context"
	"sync"
)

type deferredKey struct{}

// ContextWithDeferred returns a connection context carrying use, which switches
// the connection to its configured congestion control. It runs at most once,
// when a handler calls UseDeferred.
func ContextWithDeferred(ctx context.Context, use func()) context.Context {
	return context.WithValue(ctx, deferredKey{}, sync.OnceFunc(use))
}

// UseDeferred switches the connection ctx belongs to to its configured
// congestion control, if the listener left that to the handler.
func UseDeferred(ctx context.Context) {
	if use, ok := ctx.Value(deferredKey{}).(func()); ok {
		use()
	}
}
