//go:build !linux

package executor

import "opsview/internal/model"

func (*Engine) scanSaaSSecondaryCertificates(model.Resource) error { return nil }
