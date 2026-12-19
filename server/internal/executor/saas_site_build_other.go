//go:build !linux

package executor

import "net/http"

func (e *Engine) handleSaaSSiteBuild(w http.ResponseWriter, r *http.Request) {
	http.NotFound(w, r)
}
