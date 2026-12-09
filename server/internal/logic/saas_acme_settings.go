package logic

import (
	"opsview/internal/model"
	"opsview/internal/saasintegration"
)

const SaaSACMETermsSetting = "saas-acme-terms-accepted"

func (a *App) saasACMEContact(allowlist, principal, fallback string) (string, error) {
	if !saasintegration.IsBoundPrincipal(allowlist, principal) {
		return fallback, nil
	}
	var panel model.Config
	_ = a.Store.Setting("panel", &panel)
	email := panel.String("certificateEmail")
	if !saasintegration.ValidACMEContact(email) {
		return "", saasintegration.ErrACMEEmailRequired
	}
	var accepted bool
	_ = a.Store.Setting(SaaSACMETermsSetting, &accepted)
	if !accepted {
		return "", saasintegration.ErrACMETermsRequired
	}
	return email, nil
}
