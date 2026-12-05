//go:build !linux

package executor

import "errors"

func (e *Engine) SaaSHandoffPublicKey() (string, error) {
	return "", errors.New("SaaS handoff requires the Linux executor")
}
