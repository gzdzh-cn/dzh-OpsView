//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"opsview/internal/dao"
	"opsview/internal/logic"
	"opsview/internal/model"
	"opsview/internal/saasintegration"
	"opsview/internal/security"
)

func startSaaSBoundWorkflowFixture(t *testing.T, ctx context.Context, enrollment *saasintegration.Enrollment, server *saasintegration.Listener, store *dao.Store, email string) string {
	t.Helper()
	dir := t.TempDir()
	for _, name := range []string{"direct", "forwarded"} {
		socket, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		address := socket.Addr().String()
		_ = socket.Close()
		advertised := address
		if name == "forwarded" {
			forward, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = forward.Close() })
			advertised = forward.Addr().String()
			go relayFixtureTCP(forward, address)
		}
		listener, err := server.ListenAlongside(address)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = listener.Close() })
		id := security.ID()
		credential, err := enrollment.IssueBound(id, &saasintegration.BoundConnectionInput{
			Listen: address, Endpoint: "https://" + advertised, Sources: []string{"127.0.0.1/32"},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(credential), 0600); err != nil {
			t.Fatal(err)
		}
		go func() {
			tick := time.NewTicker(30 * time.Millisecond)
			defer tick.Stop()
			confirmation := name + "-confirm"
			bound := false
			for {
				select {
				case <-ctx.Done():
					return
				case <-tick.C:
					if bound {
						if _, err := os.Stat(filepath.Join(dir, "regenerate")); err != nil {
							continue
						}
						in := saasintegration.BoundConnectionInput{
							Listen: address, Endpoint: "https://" + advertised, Sources: []string{"127.0.0.1/32"},
						}
						credential, err := enrollment.ConfigureBound(id, in, saasintegration.EnvironmentAuthorization{Enabled: true}, true)
						if err != nil {
							t.Error(err)
							return
						}
						if err := os.WriteFile(filepath.Join(dir, "rebind"), []byte(credential), 0600); err != nil {
							t.Error(err)
							return
						}
						bound, confirmation = false, "rebind-confirm"
					}
					raw, err := os.ReadFile(filepath.Join(dir, confirmation))
					if err != nil {
						continue
					}
					var claim saasintegration.BoundCandidate
					if json.Unmarshal(raw, &claim) != nil {
						continue
					}
					if err := enrollment.ConfirmBound(id, claim.Request, claim.Code); err == nil {
						if name != "direct" || confirmation == "rebind-confirm" {
							return
						}
						bound = true
					}
				}
			}
		}()
	}
	go func() {
		tick := time.NewTicker(30 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				if _, err := os.Stat(filepath.Join(dir, "accept-terms")); err == nil {
					_ = store.Set("panel", model.Config{"certificateEmail": email})
					_ = store.Set(logic.SaaSACMETermsSetting, true)
					return
				}
			}
		}
	}()
	return dir
}

func relayFixtureTCP(listener net.Listener, target string) {
	for {
		incoming, err := listener.Accept()
		if err != nil {
			return
		}
		go func() {
			defer incoming.Close()
			outgoing, err := net.DialTimeout("tcp", target, time.Second)
			if err != nil {
				return
			}
			defer outgoing.Close()
			go func() {
				_, _ = io.Copy(outgoing, incoming)
				_ = outgoing.(*net.TCPConn).CloseWrite()
			}()
			_, _ = io.Copy(incoming, outgoing)
		}()
	}
}
