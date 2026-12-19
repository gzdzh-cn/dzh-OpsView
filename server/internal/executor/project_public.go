package executor

import (
	"encoding/json"
	"os"
	"strconv"
)

func publicProjectPort() int {
	value := os.Getenv("OPSVIEW_HTTPS_PORT")
	if value == "" {
		return 443
	}
	port, err := strconv.Atoi(value)
	if err != nil || port < 1 || port > 65535 {
		return 0
	}
	return port
}
func projectRegistration(raw []byte) string {
	var fields map[string]any
	if json.Unmarshal(raw, &fields) != nil || fields == nil {
		return ""
	}
	// Keep application configuration and probe arguments in the executor.
	if definition, ok := fields["Definition"].(string); ok && definition != "" {
		var app struct {
			Program, Visitor string
			Arguments        []string
		}
		if json.Unmarshal([]byte(definition), &app) != nil {
			return ""
		}
		fields["Program"], fields["Visitor"], fields["Arguments"] = app.Program, app.Visitor, app.Arguments
	}
	delete(fields, "Definition")
	fields["PublicPort"] = publicProjectPort()
	data, _ := json.Marshal(fields)
	return string(data)
}
