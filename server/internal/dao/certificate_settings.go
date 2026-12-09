package dao

import (
	"database/sql"
	"errors"
	"net/url"
	"os"
	"path/filepath"

	"opsview/internal/model"
	"opsview/internal/preferences"
	"opsview/internal/security"
)

// ReadCertificateEmail reads the same encrypted setting used by the panel,
// without running migrations or creating files from the executor or ov CLI.
func ReadCertificateEmail(panelDir string) (string, error) {
	key, err := os.ReadFile(filepath.Join(panelDir, "master.key"))
	if err != nil {
		return "", err
	}
	vault, err := security.VaultFromKey(key)
	if err != nil {
		return "", err
	}
	dsn := (&url.URL{Scheme: "file", Path: filepath.Join(panelDir, "opsview.db"), RawQuery: "mode=ro&_pragma=query_only(1)&_pragma=busy_timeout(5000)"}).String()
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return "", err
	}
	defer db.Close()
	store := Store{DB: db, Vault: vault}
	panel := model.Config{}
	if err := store.Setting("panel", &panel); err != nil || !preferences.ValidCertificateEmail(panel.String("certificateEmail")) {
		return "", errors.New("请先在面板设置 → 常用设置填写证书申请邮箱")
	}
	return panel.String("certificateEmail"), nil
}
