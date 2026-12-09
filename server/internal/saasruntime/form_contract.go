package saasruntime

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/mail"
	"regexp"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata"
	"unicode/utf8"
)

// The field IDs and wire format match SaaS's published Webman form contract.
var identifierLanguage = regexp.MustCompile(`^[A-Za-z0-9_-]{1,80}$`)

// FormDefinition is captured with the release, never reconstructed from draft
// fields during a visitor request. It contains no submission, token or secret.
type FormDefinition struct {
	TypeID          int64       `json:"type_id"`
	Kind            int         `json:"form_type"`
	Language        string      `json:"lang"`
	Name            string      `json:"name"`
	Review          bool        `json:"review"`
	Interval        int         `json:"interval"`
	ForeignPhone    bool        `json:"foreign_phone"`
	CaptchaOptional bool        `json:"captcha_optional,omitempty"`
	Fields          []FormField `json:"fields"`
}
type FormField struct {
	ID       int64  `json:"attr_id"`
	Name     string `json:"attr_name"`
	Type     int    `json:"attr_input_type"`
	Required bool   `json:"required"`
	Validate int    `json:"validate_type"`
	Real     bool   `json:"real_validate"`
	Values   string `json:"attr_values"`
}

func (f FormDefinition) Key() string {
	return strconv.Itoa(f.Kind) + ":" + strconv.FormatInt(f.TypeID, 10)
}
func (f FormDefinition) Validate() error {
	if f.TypeID < 1 || f.TypeID > 2147483647 || f.Kind < 0 || f.Kind > 1 || !identifierLanguage.MatchString(f.Language) || !utf8.ValidString(f.Name) || len(f.Name) > 1020 || f.Interval < 0 || f.Interval > 86400 || len(f.Fields) < 1 || len(f.Fields) > 100 {
		return errors.New("invalid published form definition")
	}
	seen := map[int64]bool{}
	size := 0
	for _, v := range f.Fields {
		if v.ID < 1 || v.ID > 4294967295 || seen[v.ID] || !utf8.ValidString(v.Name) || utf8.RuneCountInString(v.Name) > 60 || strings.TrimSpace(v.Name) == "" || !utf8.ValidString(v.Values) || len(v.Values) > 60000 || v.Type < 0 || v.Type > 11 || v.Validate < 0 || v.Validate > 7 {
			return errors.New("invalid published form field")
		}
		seen[v.ID] = true
		size += len(v.Name) + len(v.Values)
	}
	if size > 256<<10 {
		return errors.New("published form definition budget exceeded")
	}
	return nil
}

// Unsupported dynamic fields fail publication explicitly, including optional
// ones, rather than silently changing the meaning of an existing theme.
func (f FormDefinition) StaticSupported() error {
	if e := f.Validate(); e != nil {
		return e
	}
	for _, v := range f.Fields {
		if v.Real || v.Type == 5 || v.Type == 8 || v.Type == 9 || v.Type == 11 {
			return errors.New("public form upload, region or real-code adapter has not passed compatibility gate")
		}
		if v.Validate != 0 && v.Validate != 1 && v.Validate != 2 && v.Validate != 6 && v.Validate != 7 {
			return errors.New("unregistered public form validation")
		}
		if v.Type == 1 || v.Type == 3 || v.Type == 4 {
			opts := strings.Split(strings.ReplaceAll(v.Values, "\r\n", "\n"), "\n")
			if len(opts) > 100 {
				return errors.New("public form option budget exceeded")
			}
			seen := map[string]bool{}
			for _, s := range opts {
				if s == "" || seen[s] || len(s) > 2000 {
					return errors.New("invalid public form option")
				}
				seen[s] = true
			}
		}
	}
	return nil
}

type formHTTPError struct {
	status        int
	code, message string
}

func (e formHTTPError) Error() string                  { return e.code }
func formFault(status int, code, message string) error { return formHTTPError{status, code, message} }

func decodeFormBody(r io.Reader, out any) error {
	raw, e := io.ReadAll(r)
	if e != nil {
		return formHTTPError{413, "FORM_BODY_LIMIT", "表单提交内容超过限制"}
	}
	if len(raw) == 0 || len(bytes.TrimSpace(raw)) == 0 || bytes.TrimSpace(raw)[0] != '{' {
		return formHTTPError{400, "FORM_BODY", "表单数据格式无效"}
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var visit func(int) error
	visit = func(depth int) error {
		if depth > 16 {
			return errors.New("form depth")
		}
		t, e := d.Token()
		if e != nil {
			return e
		}
		delim, ok := t.(json.Delim)
		if !ok {
			return nil
		}
		switch delim {
		case '{':
			seen := map[string]bool{}
			for d.More() {
				t, e := d.Token()
				if e != nil {
					return e
				}
				key, ok := t.(string)
				if !ok || seen[key] {
					return errors.New("duplicate form key")
				}
				seen[key] = true
				if e = visit(depth + 1); e != nil {
					return e
				}
			}
		case '[':
			for d.More() {
				if e = visit(depth + 1); e != nil {
					return e
				}
			}
		default:
			return errors.New("invalid delimiter")
		}
		_, e = d.Token()
		return e
	}
	if e = visit(0); e != nil {
		return formHTTPError{400, "FORM_BODY", "表单数据格式或重复字段无效"}
	}
	if e = requireFormEOF(d); e != nil {
		return formHTTPError{400, "FORM_BODY", "表单数据格式无效"}
	}
	d = json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if e = d.Decode(out); e != nil {
		return formHTTPError{400, "FORM_BODY", "表单字段格式无效"}
	}
	return nil
}
func requireFormEOF(d *json.Decoder) error {
	var extra any
	if e := d.Decode(&extra); e != io.EOF {
		return errors.New("trailing public form data")
	}
	return nil
}

var publicPhone = regexp.MustCompile(`^1[3-9][0-9]{9}$`)
var publicForeignPhone = regexp.MustCompile(`^[0-9+\-]{3,32}$`)

func validatedFormValues(f FormDefinition, input map[string][]string) (map[int64]string, error) {
	if len(input) > len(f.Fields) {
		return nil, formFault(422, "FORM_FIELDS", "提交字段不属于当前表单")
	}
	allowed := map[string]FormField{}
	for _, v := range f.Fields {
		allowed["attr_"+strconv.FormatInt(v.ID, 10)] = v
	}
	for k := range input {
		if _, ok := allowed[k]; !ok {
			return nil, formFault(422, "FORM_FIELDS", "提交字段不属于当前表单")
		}
	}
	out := map[int64]string{}
	size := 0
	for _, field := range f.Fields {
		parts, present := input["attr_"+strconv.FormatInt(field.ID, 10)]
		if len(parts) > 100 || field.Type != 4 && len(parts) > 1 {
			return nil, formFault(422, "FORM_FIELDS", field.Name+"格式不正确")
		}
		for _, v := range parts {
			if !utf8.ValidString(v) || strings.ContainsRune(v, 0) {
				return nil, formFault(422, "FORM_FIELDS", field.Name+"格式不正确")
			}
		}
		value := strings.TrimSpace(strings.Join(parts, "\n"))
		if field.Required && value == "" {
			return nil, formFault(422, "FORM_REQUIRED", field.Name+"不能为空")
		}
		if len(value) > 60000 {
			return nil, formFault(422, "FORM_LENGTH", field.Name+"内容过长")
		}
		size += len(value)
		if size > 65535 {
			return nil, formFault(422, "FORM_LENGTH", "提交内容超过限制")
		}
		if value != "" {
			if field.Type == 1 || field.Type == 3 || field.Type == 4 {
				options := strings.Split(strings.ReplaceAll(field.Values, "\r\n", "\n"), "\n")
				seen := map[string]bool{}
				for _, v := range parts {
					found := false
					for _, o := range options {
						if v == o {
							found = true
						}
					}
					if !found || seen[v] {
						return nil, formFault(422, "FORM_OPTION", field.Name+"选项无效")
					}
					seen[v] = true
				}
			}
			switch field.Validate {
			case 1, 6:
				valid := publicPhone.MatchString(value)
				if f.ForeignPhone {
					valid = publicForeignPhone.MatchString(value)
				}
				if !valid {
					return nil, formFault(422, "FORM_FORMAT", field.Name+"格式不正确")
				}
			case 2, 7:
				a, e := mail.ParseAddress(value)
				if e != nil || a.Address != value || strings.ContainsAny(value, "\r\n") {
					return nil, formFault(422, "FORM_FORMAT", field.Name+"格式不正确")
				}
			}
			if field.Type == 10 {
				n, e := strconv.ParseInt(value, 10, 32)
				if e != nil || n < 0 {
					zone, err := time.LoadLocation("Asia/Shanghai")
					if err != nil {
						return nil, err
					}
					date, e := time.ParseInLocation("2006-01-02 15:04:05", value, zone)
					if e != nil || date.Unix() < 0 || date.Unix() > 2147483647 {
						return nil, formFault(422, "FORM_FORMAT", field.Name+"时间格式应为 YYYY-MM-DD HH:mm:ss")
					}
					n = date.Unix()
				}
				value = strconv.FormatInt(n, 10)
			}
		}
		if present || field.Required {
			out[field.ID] = value
		}
	}
	return out, nil
}
