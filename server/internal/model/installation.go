package model

const NativeInstallMinFreeBytes = 6 << 30

// Installed also recognizes successful installations made before installedAt
// was recorded for every software type.
func (r Resource) Installed() bool {
	if r.Status == "uninstalled" || r.Config.Bool("retainedData") || r.Config.Bool("installationIncomplete") {
		return false
	}
	return r.Config.String("installedAt") != "" || r.Status == "ready" || r.Status == "running" || r.Status == "stopped"
}
