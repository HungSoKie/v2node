package core

import (
	"encoding/json"
	"maps"

	coreConf "github.com/xtls/xray-core/infra/conf"
)

// flattenLegacySettings rewrites the nested "servers"/"vnext" form of outbound
// settings to the flat form. xray-core no longer accepts the nested one, but
// outbound plans saved in the panel still use it, and skipping such an outbound
// would send its traffic through the default outbound instead.
//
// The nested form only ever allowed one server with at most one user. Anything
// else is left alone for xray-core to reject.
func flattenLegacySettings(outbound *coreConf.OutboundDetourConfig) {
	if outbound.Settings == nil {
		return
	}
	var settings map[string]json.RawMessage
	if json.Unmarshal(*outbound.Settings, &settings) != nil {
		return
	}
	nested := "servers"
	if _, ok := settings[nested]; !ok {
		nested = "vnext"
	}
	var servers []map[string]json.RawMessage
	if json.Unmarshal(settings[nested], &servers) != nil || len(servers) != 1 {
		return
	}
	server := servers[0]
	var users []map[string]json.RawMessage
	if raw, ok := server["users"]; ok {
		if json.Unmarshal(raw, &users) != nil || len(users) > 1 {
			return
		}
		delete(server, "users")
	}

	delete(settings, nested)
	if len(users) == 1 {
		maps.Copy(settings, users[0])
	}
	maps.Copy(settings, server)
	flat, err := json.Marshal(settings)
	if err != nil {
		return
	}
	outbound.Settings = (*json.RawMessage)(&flat)
}
