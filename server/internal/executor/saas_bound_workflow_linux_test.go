//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"os/exec"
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

// Only operator environment readiness is supplied by the fixture. Site
// provisioning still runs its live relay, DNS, certificate and ingress checks.
type runtimeQuickstartEnvironment struct{}

func (runtimeQuickstartEnvironment) EnvironmentStatus(context.Context, saasintegration.EnvironmentIdentity) (saasintegration.EnvironmentStatus, error) {
	return saasintegration.EnvironmentStatus{Allowed: true, Ready: true, HasEmail: true, TermsAccepted: true,
		WebServer: "nginx", Checks: []saasintegration.EnvironmentCheck{}}, nil
}

func (runtimeQuickstartEnvironment) EnvironmentRequest(context.Context, saasintegration.EnvironmentIdentity, string, *saasintegration.EnvironmentInput) (saasintegration.EnvironmentReceipt, error) {
	return saasintegration.EnvironmentReceipt{}, saasintegration.ErrEnvironmentDenied
}

func runSaaSRuntimeQuickstart(t *testing.T, ctx context.Context, enrollment *saasintegration.Enrollment, server *saasintegration.Listener, domain, ingressCA, root string) {
	t.Helper()
	work := os.Getenv("SAAS_QUICKSTART_REPO")
	if !filepath.IsAbs(work) || !filepath.IsAbs(os.Getenv("SAAS_QUICKSTART_BINARY")) {
		t.Fatal("isolated SaaS binary and checkout are required")
	}
	socket, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := socket.Addr().String()
	_ = socket.Close()
	listener, err := server.ListenAlongside(address)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	dir := t.TempDir()
	id := security.ID()
	credential, err := enrollment.IssueBound(id, &saasintegration.BoundConnectionInput{
		Listen: address, Endpoint: "https://" + address, Sources: []string{"127.0.0.1/32"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "credential"), []byte(credential), 0600); err != nil {
		t.Fatal(err)
	}
	claims, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		tick := time.NewTicker(30 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-claims.Done():
				return
			case <-tick.C:
				raw, err := os.ReadFile(filepath.Join(dir, "confirmation"))
				var claim saasintegration.BoundCandidate
				if err == nil && json.Unmarshal(raw, &claim) == nil {
					if err := enrollment.ConfirmBoundEnvironment(id, claim.Request, claim.Code, saasintegration.EnvironmentAuthorization{Enabled: true}); err != nil {
						t.Error(err)
					}
					return
				}
			}
		}
	}()
	cmd := exec.CommandContext(ctx, os.Getenv("SAAS_QUICKSTART_BINARY"), "-test.v", "-test.run", "^TestQuickUseOriginalTheme$")
	cmd.Dir = filepath.Join(work, "internal", "cms")
	cmd.Env = append(os.Environ(), "SAAS_QUICKSTART_BOUND_DIR="+dir, "SAAS_QUICKSTART_DOMAIN="+domain,
		"SAAS_QUICKSTART_INGRESS_CA="+ingressCA, "SAAS_QUICKSTART_NODE_ROOT="+root)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		t.Fatal("SaaS queue and runtime workflow:", err)
	}
}
