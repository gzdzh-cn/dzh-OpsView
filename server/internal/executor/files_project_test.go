package executor

import (
	"strings"
	"testing"
)

func TestProjectPreviewRedactsNestedValues(t *testing.T) {
	for _, test := range []struct{ name, input string }{
		{"site.json", `{"replica":{"cache_key":"hidden-value","host":"example.test"},"rows":[{"apiKey":"hidden-value"}]}`},
		{"receipt", `{"authorization":"Bearer hidden-value","name":"example.test"}`},
		{"access.log", `example.test?token=hidden-value`},
		{"process.log", `example.test Bearer hidden-value`},
		{"service.conf", `example.test dsn=hidden-value`},
		{"example.php", `example.test 'password' => 'hidden-value'`},
	} {
		got, err := projectPreview(test.name, []byte(test.input))
		if err != nil || strings.Contains(got, "hidden-value") || !strings.Contains(got, "example.test") {
			t.Fatalf("unsafe or incomplete preview for %s", test.name)
		}
	}
	for _, name := range []string{"broken.json", ".env", "db.sqlite-wal", "key.pem"} {
		if _, err := projectPreview(name, []byte("malformed")); err == nil {
			t.Fatalf("previewed %s", name)
		}
	}
}
