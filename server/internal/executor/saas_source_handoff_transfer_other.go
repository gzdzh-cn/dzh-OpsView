//go:build !linux

package executor

import "net/http"

func (e *Engine) handleSaaSSourceHandoffDownload(w http.ResponseWriter, r *http.Request) {
	http.NotFound(w, r)
}
