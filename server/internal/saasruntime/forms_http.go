package saasruntime

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// Forms binds a handler to the same immutable revision as the site's static
// files. The enclosing site service must check current access policy and pass
// the verified client IP; this handler never trusts a public forwarding header.
type Forms struct {
	store    *MessageStore
	revision string
	scheme   string
	hosts    map[string]bool
	fields   map[string]FormDefinition
}

func NewForms(store *MessageStore, revision, scheme string, hosts []string, fields map[string]FormDefinition) (*Forms, error) {
	if store == nil || !idPattern.MatchString(revision) || (scheme != "https" && scheme != "http") || len(hosts) == 0 || len(hosts) > 128 || len(fields) > 200 {
		return nil, errors.New("invalid site forms configuration")
	}
	f := &Forms{store: store, revision: revision, scheme: scheme, hosts: make(map[string]bool, len(hosts)), fields: make(map[string]FormDefinition, len(fields))}
	for _, host := range hosts {
		value, err := url.Parse(scheme + "://" + host)
		if err != nil || value.Host != host || host == "" || value.Hostname() == "" || value.User != nil || value.Path != "" || value.RawQuery != "" || value.Fragment != "" || value.ForceQuery {
			return nil, errors.New("invalid site forms authority")
		}
		f.hosts[host] = true
	}
	for key, item := range fields {
		if key != item.Key() || item.StaticSupported() != nil {
			return nil, errors.New("incompatible published form")
		}
		item.Fields = append([]FormField(nil), item.Fields...)
		f.fields[key] = item
	}
	return f, nil
}

type formRoute struct{ key, action string }

func parseFormRoute(u *url.URL) formRoute {
	p := strings.Split(u.Path, "/")
	if len(p) != 6 || p[0] != "" || p[1] != "__site" || p[2] != "forms" || (p[3] != "0" && p[3] != "1") ||
		u.RawPath != "" || u.RawQuery != "" || u.ForceQuery {
		return formRoute{}
	}
	id, err := strconv.ParseInt(p[4], 10, 32)
	if err != nil || id < 1 || strconv.FormatInt(id, 10) != p[4] {
		return formRoute{}
	}
	if p[5] != "challenge" && p[5] != "submit" && p[5] != "receipt" {
		return formRoute{}
	}
	return formRoute{key: p[3] + ":" + p[4], action: p[5]}
}

func writeForm(w http.ResponseWriter, status int, code, message string, data any) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(struct {
		Code    string `json:"code"`
		Message string `json:"msg"`
		Data    any    `json:"data"`
	}{code, message, data})
}

func (f *Forms) Serve(w http.ResponseWriter, r *http.Request, clientIP string) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeForm(w, 405, "FORM_METHOD", "请使用表单提交", nil)
		return
	}
	route := parseFormRoute(r.URL)
	if route.key == "" {
		writeForm(w, 400, "FORM_ROUTE", "表单地址无效", nil)
		return
	}
	form, found := f.fields[route.key]
	if !found && route.action != "receipt" {
		writeForm(w, 404, "FORM_NOT_PUBLISHED", "该表单尚未发布", nil)
		return
	}
	if !f.hosts[r.Host] || len(r.Header.Values("Origin")) != 1 || r.Header.Get("Origin") != f.scheme+"://"+r.Host || r.Header.Get("Sec-Fetch-Site") == "cross-site" {
		writeForm(w, 403, "FORM_ORIGIN", "请从本站页面提交", nil)
		return
	}
	if len(r.Header.Values("Content-Type")) != 1 || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Content-Encoding") != "" {
		writeForm(w, 415, "FORM_ENCODING", "表单格式无效", nil)
		return
	}
	const cookieName = "saas_form_visitor"
	visitor, count := "", 0
	for _, cookie := range r.Cookies() {
		if cookie.Name == cookieName {
			visitor = cookie.Value
			count++
		}
	}
	if count > 1 || (count == 1 && !hashPattern.MatchString(visitor)) {
		writeForm(w, 400, "FORM_VISITOR", "访问标识无效", nil)
		return
	}
	setCookie := false
	if count == 0 {
		if route.action != "challenge" {
			writeForm(w, 403, "FORM_VISITOR", "请先获取本站验证码", nil)
			return
		}
		var err error
		if visitor, err = token(32); err != nil {
			writeForm(w, 503, "FORM_UNAVAILABLE", "表单服务暂不可用", nil)
			return
		}
		setCookie = true
	}
	body := http.MaxBytesReader(w, r.Body, 96<<10)
	var err error
	var out any
	switch route.action {
	case "challenge":
		if err = decodeFormBody(body, &struct{}{}); err == nil {
			out, err = f.store.Challenge(r.Context(), f.revision, form, visitor, clientIP)
		}
	case "submit":
		var in FormSubmission
		if err = decodeFormBody(body, &in); err == nil {
			ua := strings.ToLower(r.UserAgent())
			in.Mobile = strings.Contains(ua, "mobile") || strings.Contains(ua, "android") || strings.Contains(ua, "iphone")
			out, err = f.store.Submit(r.Context(), f.revision, form, visitor, clientIP, in)
		}
	case "receipt":
		var in struct {
			Token string `json:"token"`
		}
		if err = decodeFormBody(body, &in); err == nil {
			out, err = f.store.Receipt(r.Context(), route.key, visitor, clientIP, in.Token)
		}
	}
	if err != nil {
		var fault formHTTPError
		if errors.As(err, &fault) {
			writeForm(w, fault.status, fault.code, fault.message, nil)
		} else {
			writeForm(w, 503, "FORM_UNAVAILABLE", "表单提交未确认，请先核对结果再重试", nil)
		}
		return
	}
	if setCookie {
		http.SetCookie(w, &http.Cookie{Name: cookieName, Value: visitor, Path: "/__site/forms/", HttpOnly: true, Secure: f.scheme == "https", SameSite: http.SameSiteStrictMode, MaxAge: 86400})
	}
	writeForm(w, 200, "OK", "操作成功", out)
}
