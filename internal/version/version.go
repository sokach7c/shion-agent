// Package version holds the shion-agent version. Release builds inject the
// version matching the signed manifest through ldflags.
package version

var Version = "0.1.0"

// UserAgent identifies the Agent in outbound requests; it is never used for authentication.
const UserAgent = "shion-agent/0.1"
