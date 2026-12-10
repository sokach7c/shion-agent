// Package runtimeassets embeds the scripts required by Agent maintenance commands.
package runtimeassets

import _ "embed"

//go:embed agent-upgrade.sh
var AgentUpgrade string

//go:embed agent-uninstall.sh
var AgentUninstall string
