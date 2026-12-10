package httpapi

// Agent management routes shared by the inbound transport and the API handlers.
const (
	PathAgentInfo      = "/api/v1/agent/info"
	PathAgentMasterURL = "/api/v1/agent/master-url"
	PathAgentUpgrade   = "/api/v1/agent/upgrade"
	PathLog            = "/api/v1/logs"
	PathLogCleanup     = "/api/v1/logs/files/cleanup"
	PathLogFiles       = "/api/v1/logs/files"
)
