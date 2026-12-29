package intercept

import "context"

type unasked struct{}

// Unasked marks what the engine looks at by itself: the page of a new asset, the first look at
// a hunt's address. No agent chose to send it, so it never deletes anything.
func Unasked(ctx context.Context) context.Context {
	return context.WithValue(ctx, unasked{}, true)
}

// IsUnasked reports a request of Unasked, also where the target sends it on to.
func IsUnasked(ctx context.Context) bool {
	return ctx.Value(unasked{}) != nil
}
