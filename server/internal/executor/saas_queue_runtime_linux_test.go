//go:build linux

package executor

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"testing"

	"opsview/internal/dao"
	"opsview/internal/saasintegration"
)

const queueRuntimeHandoff = "/queue-handoff"

var queueRelayToken = regexp.MustCompile(`^[a-f0-9]{64}$`)

type queueRuntimeFixture struct {
	ctx                                             context.Context
	engine                                          *Engine
	store                                           *dao.Store
	node, principal, pki, serverPin, site, resource string
	changeAPI                                       func(bool) error
}

type queueRuntimeCommand struct {
	Action string `json:"action"`
	Site   string `json:"site_id"`
	Port   int    `json:"port,omitempty"`
	Token  string `json:"token,omitempty"`
}

type queueRuntimeResult struct {
	Messages int `json:"messages"`
	Pending  int `json:"pending"`
}

func newQueueRuntimeFixture(t *testing.T, ctx context.Context, engine *Engine, store *dao.Store, node, principal string) *queueRuntimeFixture {
	t.Helper()
	pki := t.TempDir()
	cert, key, ca, _, client := saasTLSFixture(t, pki, "host.docker.internal")
	fp := func() string {
		b, err := os.ReadFile(cert)
		if err != nil {
			t.Fatal(err)
		}
		block, _ := pem.Decode(b)
		if block == nil {
			t.Fatal("invalid isolated relay certificate")
		}
		leaf, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		return saasHash(leaf.RawSubjectPublicKeyInfo)
	}()
	for name, source := range map[string]string{"relay-server.crt": cert, "relay-server.key": key, "relay-ca.crt": ca, "relay-client.crt": filepath.Join(pki, "machine.crt")} {
		raw, err := os.ReadFile(source)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(queueRuntimeHandoff, name), raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if len(client.Certificate) != 1 {
		t.Fatal("relay fixture identity missing")
	}
	return &queueRuntimeFixture{ctx: ctx, engine: engine, store: store, node: node, principal: principal, pki: pki, serverPin: fp}
}

func (f *queueRuntimeFixture) poll(t *testing.T) {
	t.Helper()
	command := filepath.Join(queueRuntimeHandoff, "runtime-command.json")
	file, err := os.Open(command)
	if os.IsNotExist(err) {
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	var in queueRuntimeCommand
	d := json.NewDecoder(io.LimitReader(file, 8192))
	d.DisallowUnknownFields()
	err = d.Decode(&in)
	extra := d.Decode(new(any))
	file.Close()
	if err != nil || extra != io.EOF || !saasID.MatchString(in.Site) || f.site != "" && in.Site != f.site {
		t.Fatal("invalid isolated runtime command")
	}
	if err := os.Remove(command); err != nil {
		t.Fatal(err)
	}
	f.site = in.Site
	f.resource, err = f.store.ResolveSaaSProvision(f.ctx, saasintegration.ProvisionKey{Node: f.node, Principal: f.principal, Site: in.Site})
	if err != nil || !saasID.MatchString(f.resource) {
		t.Fatal("queue runtime site is not owned by the fixture")
	}
	site, err := f.store.ResourceContext(f.ctx, f.resource)
	if err != nil || site.Kind != "site" {
		t.Fatal("queue runtime site registration unavailable")
	}
	var count func(string) (int64, error)
	var seed func(string) (int64, error)
	if site.Config.Bool("saasMySQLMessages") {
		row, err := f.store.ResourceContext(f.ctx, site.Config.String("databaseId"))
		if err != nil {
			t.Fatal("queue runtime database registration unavailable")
		}
		database, instance, ok := f.engine.saasMySQLLocalDatabase(row, f.site)
		if !ok || !database.Config.Bool("saasMySQLMessages") {
			t.Fatal("queue runtime has no verified dedicated MySQL database")
		}
		count = func(table string) (int64, error) {
			return f.engine.scalar(f.ctx, instance, database.Name, "SELECT COUNT(*) FROM "+table+";")
		}
		seed = func(token string) (int64, error) {
			// Both values are SHA-256 digests, encoded as hex.
			return f.engine.scalar(f.ctx, instance, database.Name, "UPDATE challenges SET answer='"+
				saasHash([]byte(token+":31742"))+"' WHERE token='"+saasHash([]byte(token))+"' AND accepted=0; SELECT ROW_COUNT();")
		}
	} else {
		data := filepath.Join(f.engine.Root, "saas-managed", f.resource, "state", "messages.sqlite")
		db, err := sql.Open("sqlite", "file:"+data+"?mode=rw&_pragma=busy_timeout(3000)")
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		count = func(table string) (int64, error) {
			var n int64
			err := db.QueryRowContext(f.ctx, "SELECT COUNT(*) FROM "+table).Scan(&n)
			return n, err
		}
		seed = func(token string) (int64, error) {
			result, err := db.ExecContext(f.ctx, "UPDATE challenges SET answer=? WHERE token=? AND accepted=0",
				saasHash([]byte(token+":31742")), saasHash([]byte(token)))
			if err != nil {
				return 0, err
			}
			return result.RowsAffected()
		}
	}
	switch in.Action {
	case "inspect":
	case "disconnect-api", "reconnect-api":
		if err := f.changeAPI(in.Action == "reconnect-api"); err != nil {
			t.Fatal(err)
		}
	case "test-captcha":
		if !queueRelayToken.MatchString(in.Token) {
			t.Fatal("invalid isolated captcha token")
		}
		// Seed one known answer in the disposable database; no public bypass.
		n, err := seed(in.Token)
		if err != nil || n != 1 {
			t.Fatal("fixture challenge is absent")
		}
	case "relay-enable":
		if in.Port < 1 || in.Port > 65535 {
			t.Fatal("invalid local queue relay port")
		}
		if err := f.enableRelay(in.Port); err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatal("unknown queue runtime command")
	}
	var result queueRuntimeResult
	for table, dst := range map[string]*int{"messages": &result.Messages, "outbox": &result.Pending} {
		n, err := count(table)
		if err != nil {
			t.Fatal("cannot count isolated message state")
		}
		*dst = int(n)
	}
	raw, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	temp := filepath.Join(queueRuntimeHandoff, "runtime-result.tmp")
	if err := os.WriteFile(temp, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(temp, filepath.Join(queueRuntimeHandoff, "runtime-result.json")); err != nil {
		t.Fatal(err)
	}
}

func (f *queueRuntimeFixture) enableRelay(port int) error {
	account, err := user.Lookup("ovs_" + f.resource[:12])
	if err != nil {
		return err
	}
	gid, err := strconv.Atoi(account.Gid)
	if err != nil {
		return err
	}
	dir := filepath.Join("/etc/opsview/saas-relays", f.resource)
	if err := os.MkdirAll(filepath.Dir(dir), 0755); err != nil {
		return err
	}
	if err := os.Mkdir(dir, 0750); err != nil {
		return err
	}
	if err := errors.Join(os.Chmod(dir, 0750), os.Chown(dir, 0, gid)); err != nil {
		return err
	}
	raw, err := json.Marshal(map[string]any{"node_id": f.node, "site_id": f.site,
		"origin": "https://" + net.JoinHostPort("host.docker.internal", strconv.Itoa(port)), "server_spki_sha256": []string{f.serverPin}})
	if err != nil {
		return err
	}
	files := map[string][]byte{"relay.json": raw}
	for name, source := range map[string]string{"relay-ca.pem": "ca.crt", "relay-client.pem": "machine.crt", "relay-client.key": "machine.key"} {
		files[name], err = os.ReadFile(filepath.Join(f.pki, source))
		if err != nil {
			return err
		}
	}
	for name, body := range files {
		file := filepath.Join(dir, name)
		if err := os.WriteFile(file, body, 0440); err != nil {
			return err
		}
		if err := errors.Join(os.Chmod(file, 0440), os.Chown(file, 0, gid)); err != nil {
			return err
		}
	}
	return f.engine.SetSaaSMessageRelay(f.ctx, f.resource, true)
}
