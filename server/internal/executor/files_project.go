package executor

import (
	"bytes"
	"debug/buildinfo"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"

	"opsview/internal/model"
	"opsview/internal/security"
)

// Resolve the descriptor again for export operations. A symlink outside a
// project must not make the original bytes available to the file manager.
func (e *Engine) exportFile(path string, follow bool) (*os.File, error) {
	f, err := e.openFile(path, follow)
	if err != nil {
		return nil, err
	}
	actual, err := fileDescriptorPath(f, path)
	if err != nil || siteProjectReadOnly(actual) || siteProjectReadOnly(path) {
		f.Close()
		return nil, errors.New("托管项目禁止导出原件")
	}
	return f, nil
}

var protectedName = regexp.MustCompile(`(?i)(^\.env($|\.)|^id_(rsa|ed25519|ecdsa)|^authorized_keys$|^\.htpasswd|credentials|private[._-]?key|\.(key|pem|pfx|p12|sqlite3?|db|crt|der|jks)([-.].*)?$)`)
var secretAssignment = regexp.MustCompile(`(?i)([\w.-]*(?:password|passwd|pwd|secret|token|dsn|access[_-]?id|signing[_-]?key|encryption[_-]?key|private[_-]?key|api[_-]?key|access[_-]?key|cache[_-]?key|authorization|credential|cookie|signature|session[_-]?id)[\w.-]*["']?\s*(?:=>|:|=)\s*)[^\r\n]*`)
var privateBlock = regexp.MustCompile(`(?s)-----BEGIN [^-]*PRIVATE KEY-----.*?(?:-----END [^-]*PRIVATE KEY-----|$)`)
var authScheme = regexp.MustCompile(`(?i)\b(Bearer|Basic)\s+[A-Za-z0-9+/_.=~-]+`)
var userInfo = regexp.MustCompile(`(://)[^/\s@]+:[^/\s@]*@`)
var releaseFlag = regexp.MustCompile(`(?:^|\s)-X[= ]main\.release=(v[0-9]+\.[0-9]+\.[0-9]+)(?:\s|$)`)

func projectSafeText(s string) string {
	s = privateBlock.ReplaceAllString(s, "********")
	s = authScheme.ReplaceAllString(s, "${1} ********")
	s = userInfo.ReplaceAllString(s, "${1}********@")
	return secretAssignment.ReplaceAllString(s, "${1}********")
}
func maskProjectJSON(value any) any {
	switch v := value.(type) {
	case map[string]any:
		for key, item := range v {
			normalized := strings.NewReplacer("_", "", "-", "", ".", "").Replace(strings.ToLower(key))
			if security.Sensitive(normalized) || strings.HasSuffix(normalized, "key") || secretAssignment.MatchString(normalized+"=") || normalized == "dsn" {
				v[key] = "********"
			} else {
				v[key] = maskProjectJSON(item)
			}
		}
	case []any:
		for i, item := range v {
			v[i] = maskProjectJSON(item)
		}
	case string:
		return projectSafeText(v)
	}
	return value
}
func projectPreview(path string, raw []byte) (string, error) {
	if protectedName.MatchString(filepath.Base(path)) || bytes.Contains(raw, []byte("PRIVATE KEY-----")) || !utf8.Valid(raw) || bytes.IndexByte(raw, 0) >= 0 {
		return "", errors.New("该文件仅支持查看属性")
	}
	if strings.EqualFold(filepath.Ext(path), ".json") || json.Valid(raw) {
		var value any
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		if !json.Valid(raw) || dec.Decode(&value) != nil {
			return "", errors.New("JSON 文件内容不完整，仅支持查看属性")
		}
		masked, err := json.MarshalIndent(maskProjectJSON(value), "", "  ")
		return string(masked), err
	}
	return projectSafeText(string(raw)), nil
}

// The same read path serves both search and preview, including aliases.
func filePreview(f *os.File, path string, st os.FileInfo) (string, bool, error) {
	actual, err := fileDescriptorPath(f, path)
	if err != nil {
		return "", false, err
	}
	managed := siteProjectReadOnly(actual)
	limit := int64(fileTextLimit)
	truncated := managed && st.Size() > limit && filepath.Ext(actual) != ".json"
	if truncated {
		limit = 256 << 10
	}
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return "", managed, err
	}
	if truncated && int64(len(raw)) > limit {
		raw = raw[:limit]
		if end := bytes.LastIndexByte(raw, '\n'); end > 0 {
			raw = raw[:end]
		} else {
			return "", true, errors.New("该文件仅支持查看属性")
		}
	}
	if int64(len(raw)) > limit || !utf8.Valid(raw) || bytes.IndexByte(raw, 0) >= 0 {
		return "", managed, errors.New("仅支持 UTF-8 文本预览")
	}
	if !managed {
		return string(raw), false, nil
	}
	text, err := projectPreview(actual, raw)
	if truncated {
		text += "\n…（仅预览前 256 KiB）"
	}
	return text, true, err
}

func (e *Engine) projectProgramInfo(item model.Config) error {
	path := item.String("path")
	f, err := e.openFile(path, false)
	if err != nil {
		return err
	}
	defer f.Close()
	digest, err := fileHash(f)
	if err != nil {
		return err
	}
	item["sha256"] = digest
	// Inspect the Go metadata without running any code as the panel user.
	if info, err := buildinfo.Read(f); err == nil {
		for _, setting := range info.Settings {
			switch setting.Key {
			case "GOARCH":
				item["architecture"] = setting.Value
			case "-ldflags":
				if match := releaseFlag.FindStringSubmatch(setting.Value); match != nil {
					item["version"] = match[1]
				}
			}
		}
	}
	return nil
}
