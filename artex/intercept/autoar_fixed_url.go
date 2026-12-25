package intercept

import "context"

// CheckFixedURL is GateRenderedURL, behind the scope guard, for an address that is written
// in the engine's own code and is no target. A block rule still stops it. No person is
// asked: the call would wait for minutes, and the guard would open an approved host to
// every command of the hunt.
func CheckFixedURL(ctx context.Context, toolName, rawURL string, _ ...string) TargetResult {
	scope, on := renderedScope(ctx)
	t, err := urlTarget(rawURL)
	if !on || scope.Interceptor == nil || err != nil {
		return GateRenderedURL(ctx, toolName, rawURL) // passes with the gate off, else refuses
	}
	input := renderedInput("url", rawURL)
	c := &targetCheck{i: scope.Interceptor, ctx: WithCall(ctx, toolName, input), scope: scope, tool: toolName, input: input, urls: []string{rawURL}}
	_, res := c.run([]Target{t})
	return res
}
