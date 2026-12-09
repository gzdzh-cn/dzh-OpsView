package saasruntime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

var (
	fixtureSite     = strings.Repeat("a", 32)
	fixtureRevision = strings.Repeat("b", 32)
	fixtureVisitor  = strings.Repeat("c", 64)
	fixtureForm     = FormDefinition{TypeID: 17, Kind: 0, Language: "cn", Name: "留言", Review: true, Fields: []FormField{
		{ID: 4, Name: "姓名", Required: true}, {ID: 8, Name: "兴趣", Type: 4, Values: "网站\n产品"},
	}}
)

func messageStoreFixture(t *testing.T) (*MessageStore, string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	s, err := OpenMessages(t.Context(), dir, fixtureSite)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	s.captcha = func() (string, string, error) { return "4132", "fixture", nil }
	return s, dir
}

func TestMessageOutboxDurableAtomicAndSiteBound(t *testing.T) {
	ctx := t.Context()
	store, dir := messageStoreFixture(t)
	ip := "192.0.2.10"
	ch, err := store.Challenge(ctx, fixtureRevision, fixtureForm, fixtureVisitor, ip)
	if err != nil {
		t.Fatal(err)
	}
	in := FormSubmission{Token: ch.Token, Captcha: "4132", Mobile: true, Values: map[string][]string{"attr_4": {"张三"}, "attr_8": {"产品", "网站"}}}
	// An outbox failure must roll back the accepted token and the message.
	if _, err := store.db.ExecContext(ctx, "CREATE TRIGGER unavailable_outbox BEFORE INSERT ON outbox BEGIN SELECT RAISE(ABORT, 'fixture: outbox unavailable'); END"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Submit(ctx, fixtureRevision, fixtureForm, fixtureVisitor, ip, in); err == nil {
		t.Fatal("acknowledged a failed transaction")
	}
	var count int
	if err := store.db.QueryRowContext(ctx, "SELECT count(*) FROM messages").Scan(&count); err != nil || count != 0 {
		t.Fatalf("partial write: %d %v", count, err)
	}
	if status, err := store.Receipt(ctx, fixtureForm.Key(), fixtureVisitor, ip, ch.Token); err != nil || status.Accepted || status.State != "not_committed" {
		t.Fatalf("uncommitted receipt: %+v %v", status, err)
	}
	if _, err := store.db.ExecContext(ctx, "DROP TRIGGER unavailable_outbox"); err != nil {
		t.Fatal(err)
	}
	second, err := OpenMessages(ctx, dir, fixtureSite)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	var parallel sync.WaitGroup
	for _, current := range []*MessageStore{store, second, store, second} {
		parallel.Add(1)
		go func(s *MessageStore) {
			defer parallel.Done()
			if status, err := s.Submit(ctx, fixtureRevision, fixtureForm, fixtureVisitor, ip, in); err != nil || !status.Accepted {
				t.Errorf("concurrent duplicate: %+v %v", status, err)
			}
		}(current)
	}
	parallel.Wait()
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	pending, err := second.Pending(ctx, 8)
	if err != nil || len(pending) != 1 {
		t.Fatalf("expected one stable outbox item, observed %d (%v)", len(pending), err)
	}
	item := pending[0]
	var msg Message
	if err := json.Unmarshal(item.Payload, &msg); err != nil || msg.ID != item.ID || msg.Site != fixtureSite || msg.Revision != fixtureRevision ||
		!msg.Mobile || !msg.Definition.Review || msg.Values[4] != "张三" || msg.Values[8] != "产品\n网站" || hash(item.Payload) != item.SHA256 {
		t.Fatalf("old form snapshot not preserved: %+v (%v)", msg, err)
	}
	otherSite := strings.Repeat("d", 32)
	if wrong, err := OpenMessages(ctx, dir, otherSite); err == nil {
		wrong.Close()
		t.Fatal("allowed other site to open existing owner database")
	}
	for _, wrong := range [][3]string{{otherSite, item.ID, item.SHA256}, {fixtureSite, item.ID, strings.Repeat("0", 64)}, {fixtureSite, otherSite, item.SHA256}} {
		if err := second.Acknowledge(ctx, wrong[0], wrong[1], wrong[2]); !errors.Is(err, ErrReceipt) {
			t.Fatalf("invalid acknowledgement: %v", err)
		}
	}
	for range 2 {
		if err := second.Acknowledge(ctx, fixtureSite, item.ID, item.SHA256); err != nil {
			t.Fatal(err)
		}
	}
	if items, err := second.Pending(ctx, 8); err != nil || len(items) != 0 {
		t.Fatalf("acknowledged item still in outbox: %d %v", len(items), err)
	}
	if err := second.db.QueryRowContext(ctx, "SELECT count(*) FROM messages").Scan(&count); err != nil || count != 1 {
		t.Fatalf("ack deleted the message: %d %v", count, err)
	}
	status, err := second.Receipt(ctx, fixtureForm.Key(), fixtureVisitor, ip, ch.Token)
	if err != nil || !status.Accepted {
		t.Fatalf("lost original visitor receipt: %+v %v", status, err)
	}
}

func faultIs(err error, code string) bool {
	var failure formHTTPError
	return errors.As(err, &failure) && failure.code == code
}

func TestFormCaptchaRateAndRevisionFences(t *testing.T) {
	store, _ := messageStoreFixture(t)
	now := time.Date(2026, 12, 2, 5, 0, 0, 0, time.UTC)
	store.now = func() time.Time { return now }
	ip := "192.0.2.11"
	ch, err := store.Challenge(t.Context(), fixtureRevision, fixtureForm, fixtureVisitor, ip)
	if err != nil {
		t.Fatal(err)
	}
	in := FormSubmission{Token: ch.Token, Captcha: "wrong", Values: map[string][]string{"attr_4": {"张三"}}}
	if _, err := store.Submit(t.Context(), fixtureRevision, fixtureForm, strings.Repeat("0", 64), ip, in); !faultIs(err, "FORM_TOKEN") {
		t.Errorf("allowed another visitor: %v", err)
	}
	if _, err := store.Submit(t.Context(), strings.Repeat("9", 32), fixtureForm, fixtureVisitor, ip, in); !faultIs(err, "FORM_POLICY_CHANGED") {
		t.Errorf("allowed another revision: %v", err)
	}
	for range 5 {
		if _, err := store.Submit(t.Context(), fixtureRevision, fixtureForm, fixtureVisitor, ip, in); !faultIs(err, "FORM_CAPTCHA") {
			t.Fatalf("wrong captcha did not consume exactly one attempt: %v", err)
		}
	}
	in.Captcha = "4132"
	if _, err := store.Submit(t.Context(), fixtureRevision, fixtureForm, fixtureVisitor, ip, in); !faultIs(err, "FORM_TOKEN") {
		t.Fatalf("captcha reused after attempt cap: %v", err)
	}
	for range 9 {
		if _, err := store.Challenge(t.Context(), fixtureRevision, fixtureForm, fixtureVisitor, ip); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.Challenge(t.Context(), fixtureRevision, fixtureForm, fixtureVisitor, "::ffff:"+ip); !faultIs(err, "FORM_RATE_LIMIT") {
		t.Fatalf("challenge IP limit bypassed by spelling: %v", err)
	}
	now = now.Add(6 * time.Minute)
	fresh, err := store.Challenge(t.Context(), fixtureRevision, fixtureForm, fixtureVisitor, ip)
	if err != nil || fresh.Token == ch.Token {
		t.Fatalf("rate window did not expire: %v", err)
	}
	if _, err := store.Receipt(t.Context(), fixtureForm.Key(), fixtureVisitor, ip, ch.Token); !faultIs(err, "FORM_TOKEN") {
		t.Fatalf("challenge active after timeout: %v", err)
	}
}

func TestFormsHTTPWorksWithoutControlPlaneAndWithChangedRelease(t *testing.T) {
	store, _ := messageStoreFixture(t)
	store.captcha = func() (string, string, error) {
		answer, image, err := newFormCaptcha()
		if !strings.HasPrefix(image, "data:image/png;base64,") || len(answer) != 4 {
			return "", "", errors.New("captcha renderer failed")
		}
		return "4132", image, err
	}
	site := "forms.test"
	previous, err := NewForms(store, fixtureRevision, "https", []string{site}, map[string]FormDefinition{fixtureForm.Key(): fixtureForm})
	if err != nil {
		t.Fatal(err)
	}
	send := func(forms *Forms, route, origin, body string, cookie *http.Cookie, status int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest("POST", "https://"+site+"/__site/forms/0/17/"+route, strings.NewReader(body))
		r.Header.Set("Origin", origin)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("User-Agent", "fixture Android")
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		forms.Serve(w, r, "192.0.2.17")
		if w.Code != status || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: expected %d, got %d %s", route, status, w.Code, w.Body.String())
		}
		return w
	}
	origin := "https://" + site
	send(previous, "challenge", "https://elsewhere.test", "{}", nil, 403)
	send(previous, "challenge?unexpected=1", origin, "{}", nil, 400)
	w := send(previous, "challenge", origin, "{}", nil, 200)
	var ch struct{ Data FormChallenge }
	if err := json.Unmarshal(w.Body.Bytes(), &ch); err != nil || !hashPattern.MatchString(ch.Data.Token) {
		t.Fatalf("invalid challenge: %v", err)
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].HttpOnly || !cookies[0].Secure || cookies[0].SameSite != http.SameSiteStrictMode {
		t.Fatal("visitor cookie missing required attributes")
	}
	send(previous, "submit", origin, `{"values":{"attr_4":["x"],"attr_4":["y"]}}`, cookies[0], 400)
	body := fmt.Sprintf(`{"token":%q,"captcha":"4132","values":{"attr_4":["王五"]}}`, ch.Data.Token)
	send(previous, "submit", origin, body, cookies[0], 200)
	send(previous, "submit", origin, strings.Replace(body, "王五", "different", 1), cookies[0], 409)
	// A later revision no longer has this form. The visitor can still
	// resolve the first response and the outbox keeps the earlier schema.
	current, err := NewForms(store, strings.Repeat("f", 32), "https", []string{site}, nil)
	if err != nil {
		t.Fatal(err)
	}
	send(current, "submit", origin, body, cookies[0], 404)
	out := send(current, "receipt", origin, fmt.Sprintf(`{"token":%q}`, ch.Data.Token), cookies[0], 200)
	var receipt struct{ Data FormResult }
	if err := json.Unmarshal(out.Body.Bytes(), &receipt); err != nil || !receipt.Data.Accepted {
		t.Fatalf("old receipt unavailable after release: %+v (%v)", receipt, err)
	}
	items, err := store.Pending(context.Background(), 1)
	if err != nil || len(items) != 1 {
		t.Fatalf("old message unavailable after release: %d (%v)", len(items), err)
	}
}

func TestFormWithoutCaptchaStillRequiresBoundOneTimeChallenge(t *testing.T) {
	store, _ := messageStoreFixture(t)
	store.captcha = func() (string, string, error) {
		t.Fatal("captcha renderer called with verification disabled")
		return "", "", nil
	}
	ctx := t.Context()
	optional := fixtureForm
	optional.CaptchaOptional = true
	ip := "192.0.2.17"
	ch, err := store.Challenge(ctx, fixtureRevision, optional, fixtureVisitor, ip)
	if err != nil || ch.CaptchaRequired || ch.Captcha != "" || ch.CaptchaLength != 0 || !hashPattern.MatchString(ch.Token) {
		t.Fatalf("expected opaque challenge only: %v", err)
	}
	in := FormSubmission{Token: ch.Token, Values: map[string][]string{"attr_4": {"中文留言"}}}
	if _, err := store.Submit(ctx, fixtureRevision, fixtureForm, fixtureVisitor, ip, in); !faultIs(err, "FORM_POLICY_CHANGED") {
		t.Fatalf("challenge crossed into release requiring captcha: %v", err)
	}
	if _, err := store.Submit(ctx, fixtureRevision, optional, strings.Repeat("a", 64), ip, in); !faultIs(err, "FORM_TOKEN") {
		t.Fatalf("challenge crossed visitor identities: %v", err)
	}
	for range 2 {
		if result, err := store.Submit(ctx, fixtureRevision, optional, fixtureVisitor, ip, in); err != nil || !result.Accepted {
			t.Fatalf("valid submission or original receipt not accepted: %v", err)
		}
	}
	if messages, err := store.Pending(ctx, 10); err != nil || len(messages) != 1 {
		t.Fatalf("expected exactly one persisted outbox item: %v", err)
	}
}
