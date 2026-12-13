// Package scripts provides the workstation updater used by the local dashboard.
package scripts

import _ "embed"

//go:embed serverupdateops-update
var BranchUpdater string
