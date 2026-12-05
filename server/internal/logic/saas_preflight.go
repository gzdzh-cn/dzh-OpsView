package logic

import (
	"opsview/internal/model"
	"strings"
)

// SaaSAuthorityTaken conservatively treats DNS wildcards and bindings on
// alternate ports as conflicts for fresh admission. Owned updates need a
// separate revision check once integration site records are implemented.
func SaaSAuthorityTaken(config model.Config, port int, host string) (taken, valid bool) {
	bindings, err := SiteBindings(config, port)
	if err != nil {
		return false, false
	}
	for _, b := range bindings {
		if b.Host == host || (strings.HasPrefix(b.Host, "*.") && strings.HasSuffix(host, b.Host[1:])) {
			return true, true
		}
	}
	return false, true
}
