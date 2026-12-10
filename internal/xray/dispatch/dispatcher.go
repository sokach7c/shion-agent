package dispatcher

import "github.com/xtls/xray-core/features/routing"

// Type returns the type token of the upstream routing.Dispatcher feature rather
// than of the custom type, so RequireFeatures resolves this *Dispatcher as the
// standard dispatcher and all xray-core traffic passes through it; only then do
// the limiter, per-user RateWriter and user traffic counters apply.
//
// Returning (*Dispatcher)(nil) would register a separate feature: traffic would
// still use the official dispatcher and none of these hooks would run.
func Type() interface{} {
	return routing.DispatcherType()
}
