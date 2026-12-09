//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"time"

	"opsview/internal/logic"
	"opsview/internal/model"
	api "opsview/internal/saasintegration"
)

const saasTargetDomainIngressProbed = "SaaS stopped domain group verified before ingress receipt"
const saasTargetDomainIngressBinding = "stopped-ingress.binding.json"
const saasStoppedIngressHeader = "X-OpsView-Stopped-Ingress"

type saasTargetDomainIngressRecord struct {
	Key                                api.ActivationKey
	Resource, Instance, Admission, Set string
	Manifest, Before, After            string
	Version                            int
	Phase                              string
}

type saasTargetDomainIngressBindingRecord struct {
	Admission api.TargetHandoffDomainAdmission
	Set       api.TargetHandoffDomainCertificateSet
	Addresses []netip.Addr
}

// This stage has no release root, runtime proxy, redirects or visitor access.
// The prepared resource remains fenced until the restore succeeds. Its
// original stored config is the rollback baseline, not the live HTTPS proof.
func (e *Engine) saasTargetHandoffDomainIngress(ctx context.Context, op model.Operation, log func(string)) (model.Config, error) {
	e.siteMu.Lock()
	defer e.siteMu.Unlock()
	return e.saasTargetHandoffDomainIngressLocked(ctx, op, log)
}

func (e *Engine) saasTargetHandoffDomainIngressLocked(ctx context.Context, op model.Operation, log func(string)) (model.Config, error) {
	base, root, key, set, digest, err := e.saasTargetHandoffCertificateInputs(ctx, op)
	if err != nil {
		return nil, err
	}
	defer root.Close()

	workDir := filepath.Join(saasTargetDomainCertificateRoot, base.Site.ID, key.Request)
	if _, err := safePath(e.Root, workDir); err != nil {
		return nil, err
	}
	work, err := root.OpenRoot(workDir)
	if err != nil {
		return nil, err
	}
	defer work.Close()
	configDir := filepath.Join("instances", base.Instance.ID, "conf", "sites")
	if _, err := safePath(e.Root, configDir); err != nil {
		return nil, err
	}
	ingress, err := root.OpenRoot(configDir)
	if err != nil {
		return nil, err
	}
	defer ingress.Close()
	if _, err := ingress.Lstat("saas-target-challenge-" + base.Site.ID + ".conf"); !errors.Is(err, os.ErrNotExist) {
		return nil, errSaaSConflict
	}

	path := base.Site.ID + ".conf"
	baseline := base.Site.Config.String("configHash")
	marker := func(domain string) string {
		return saasHash([]byte("target-stopped-ingress:v1:" + digest + ":" + domain))
	}
	acme, err := safePath(e.Root, filepath.Join("sites", base.Site.ID, "acme"))
	if err != nil {
		return nil, err
	}
	ipv6 := slices.ContainsFunc(base.Addresses, netip.Addr.Is6)
	var after []byte
	for _, m := range set.Members {
		certDir, err := safePath(e.Root, filepath.Join(workDir, saasHash([]byte(m.Domain)), "cert"))
		if err != nil {
			return nil, err
		}
		challenge := ""
		if m.Domain == base.Admission.Domains.Primary {
			challenge = acme
		}
		part, err := saasRenderStoppedDomainIngress(m.Domain, certDir, challenge, marker(m.Domain), ipv6)
		if err == nil && base.Instance.Config.String("software") == "caddy" {
			part = saasCaddyStoppedIngress(m.Domain, certDir, challenge, saasStoppedIngressHeader, marker(m.Domain), 403)
		}
		if err != nil {
			return nil, err
		}
		after = append(after, part...)
	}
	const journal = "stopped-ingress.json"
	want := saasTargetDomainIngressRecord{Key: key, Resource: base.Site.ID, Instance: base.Instance.ID,
		Admission: base.Digest, Set: digest, Manifest: base.Admission.Release, Before: baseline, After: saasHash(after),
		Version: set.Version, Phase: "switching"}
	state := want
	found := true
	if err := saasLoad(work, journal, &state); errors.Is(err, os.ErrNotExist) {
		found = false
		state = want
	} else if err != nil {
		return nil, err
	}
	compare := state
	compare.Phase = want.Phase
	if compare != want || (state.Phase != "switching" && state.Phase != "restoring" && state.Phase != "installed") {
		return nil, errSaaSConflict
	}
	observe := op.Name == saasTargetHandoffDomainIngressObserve
	if observe && (!found || state.Phase != "installed") {
		return nil, errSaaSConflict
	}
	read := func() ([]byte, error) { return saasRead(ingress, path, 16<<20) }
	actual, err := read()
	if err != nil {
		return nil, err
	}
	current := saasHash(actual)
	if current != want.Before && (!found || current != want.After) {
		return nil, errSaaSConflict
	}
	check := func(expected string) error {
		b, err := read()
		if err != nil || saasHash(b) != expected {
			return errSaaSConflict
		}
		return nil
	}
	probeOld := func(ctx context.Context, raw []byte) error {
		if err := probeSaaSWebConfig(ctx, base.Instance, raw); err != nil {
			return err
		}
		return probeSaaSDisabled(ctx, base.Instance, base.Admission.Domains.Primary)
	}
	verify := func(ctx context.Context) error {
		if !api.ConfirmTargetHandoffDomainDNS(ctx, base.Admission.Domains, base.Addresses) {
			return errSaaSConflict
		}
		for _, m := range set.Members {
			if err := verifyTargetHandoffStagedCertificate(root, key, base, set.Version, m); err != nil {
				return err
			}
		}
		return ctx.Err()
	}
	probeNew := func(ctx context.Context) error {
		bound, cancel := context.WithTimeout(ctx, 8*time.Second)
		defer cancel()
		return saasProbeStoppedDomainGroup(bound, set, base.Addresses, marker)
	}
	reply := func() (model.Config, error) {
		if check(want.After) != nil {
			return nil, errSaaSConflict
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return model.Config{"state": "ingress_stopped", "request_id": key.Request, "resource_version": set.Version,
			"admission_sha256": base.Digest, "certificate_set_sha256": digest, "ingress_sha256": want.After}, nil
	}
	binding, err := json.Marshal(saasTargetDomainIngressBindingRecord{base.Admission, set, base.Addresses})
	if err != nil || len(binding) > 64<<10 {
		return nil, errSaaSConflict
	}
	if prior, err := saasRead(work, saasTargetDomainIngressBinding, 64<<10); err == nil {
		if !bytes.Equal(prior, binding) {
			return nil, errSaaSConflict
		}
	} else if !errors.Is(err, os.ErrNotExist) || found {
		return nil, errSaaSConflict
	}

	if !found {
		if err := verify(ctx); err != nil {
			return nil, err
		}
		if err := probeOld(ctx, actual); err != nil {
			return nil, err
		}
		if err := saasStoreIngressProof(work, "stopped-ingress.before", actual); err != nil {
			return nil, err
		}
		if err := saasStoreIngressProof(work, "stopped-ingress.after", after); err != nil {
			return nil, err
		}
		if err := saasStoreIngressProof(work, saasTargetDomainIngressBinding, binding); err != nil {
			return nil, err
		}

		if err := saasJSON(work, journal, state); err != nil {
			return nil, err
		}
	}
	before, err := saasRead(work, "stopped-ingress.before", 16<<20)
	if err != nil || saasHash(before) != want.Before {
		return nil, errSaaSConflict
	}
	saved, err := saasRead(work, "stopped-ingress.after", 16<<20)
	if err != nil || !bytes.Equal(after, saved) {
		return nil, errSaaSConflict
	}
	if state.Phase == "installed" {
		// Neither a replay nor a read may reapply a completed switch.
		if current != want.After || verify(ctx) != nil || probeNew(ctx) != nil {
			return nil, errSaaSConflict
		}
		return reply()
	}

	reload := func(ctx context.Context) error {
		if err := e.webConfig(ctx, base.Instance, func(string) {}, false); err != nil {
			return err
		}
		return e.webConfig(ctx, base.Instance, func(string) {}, true)
	}
	restore := func() error {
		bound, cancel := context.WithTimeout(context.WithoutCancel(ctx), 22*time.Second)
		defer cancel()
		cfg, err := read()
		if err != nil {
			return err
		}
		switch saasHash(cfg) {
		case want.Before:
		case want.After:
			if err := saasAtomic(ingress, path, 0644, before); err != nil {
				return err
			}
		default:
			return errSaaSConflict
		}
		if err := reload(bound); err != nil {
			return err
		}
		if err := e.saasDrainReclaimWeb(bound, base.Instance, []string{marker(base.Admission.Domains.Primary)}); err != nil {
			return err
		}
		if err := probeOld(bound, before); err != nil {
			return err
		}
		if err := check(want.Before); err != nil {
			return err
		}
		// Only another explicit continuation can try the same switch again.
		return saasJSON(work, journal, want)
	}
	fail := func(cause error) (model.Config, error) {
		state.Phase = "restoring"
		if err := saasJSON(work, journal, state); err != nil {
			return nil, errors.Join(cause, err)
		}
		return nil, errors.Join(cause, restore())
	}
	if state.Phase == "restoring" {
		return nil, errors.Join(errSaaSConflict, restore())
	}
	if err := verify(ctx); err != nil {
		return fail(err)
	}
	if current != want.After || probeNew(ctx) != nil {
		if err := ctx.Err(); err != nil {
			return fail(err)
		}
		if err := check(current); err != nil {
			return nil, err
		}
		if current == want.Before {
			if err := probeOld(ctx, before); err != nil {
				return fail(err)
			}
			if err := ctx.Err(); err != nil {
				return fail(err)
			}
			if err := check(current); err != nil {
				return nil, err
			}
			if err := saasAtomic(ingress, path, 0644, after); err != nil {
				return fail(err)
			}
		}
		if err := reload(ctx); err != nil {
			return fail(err)
		}
		if err := probeNew(ctx); err != nil {
			return fail(err)
		}
	}
	log(saasTargetDomainIngressProbed)
	if err := verify(ctx); err != nil {
		return fail(err)
	}
	out, err := reply()
	if err != nil {
		return fail(err)
	}
	state.Phase = "installed"
	if err := saasJSON(work, journal, state); err != nil {
		return fail(err)
	}
	return out, nil
}

func saasRenderStoppedDomainIngress(domain, certificate, challenge, marker string, ipv6 bool) ([]byte, error) {
	validPath := func(path string) bool { return saasConfigRoot.MatchString(path) && filepath.Clean(path) == path }
	if net.ParseIP(domain) != nil || !logic.Domain.MatchString(domain) || !validPath(certificate) ||
		(challenge != "" && !validPath(challenge)) || !saasDigest.MatchString(marker) {
		return nil, errSaaSConflict
	}
	authority, _ := saasIngressAuthority(domain, 80, 80)
	tlsAuthority, _ := saasIngressAuthority(domain, 443, 443)
	v4 := "listen 80; "
	v4TLS := "listen 443 ssl; "
	if ipv6 {
		v4 += "listen [::]:80; "
		v4TLS += "listen [::]:443 ssl; "
	}
	guard := func(pattern string) string {
		return fmt.Sprintf("if ($http_host !~* \"^%s$\") { return 404; }\nif ($host != %s) { return 404; }\n", pattern, domain)
	}
	closed := fmt.Sprintf("location / { add_header %s %s always; return 403; }\n", saasStoppedIngressHeader, marker)
	httpOnly := ""
	if challenge != "" {
		httpOnly = fmt.Sprintf("location ~ \"^/[.]well-known/acme-challenge/([A-Za-z0-9_-]{1,128})$\" { root %s; default_type text/plain; limit_except GET { deny all; } }\n", challenge)
	}
	return fmt.Appendf(nil, "server { %s server_name %s;\n%s%s%s}\nserver { %s server_name %s;\n%s"+
		"ssl_certificate %s/fullchain.pem; ssl_certificate_key %s/key.pem; ssl_protocols TLSv1.2 TLSv1.3;\n%s}\n",
		v4, domain, guard(authority), httpOnly, closed, v4TLS, domain, guard(tlsAuthority), certificate, certificate, closed), nil
}

func saasProbeStoppedDomainGroup(ctx context.Context, set api.TargetHandoffDomainCertificateSet, addresses []netip.Addr, marker func(string) string) error {
	if len(addresses) == 0 || len(addresses) > 16 || len(set.Members) == 0 {
		return errSaaSConflict
	}
	pending, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan error, len(set.Members)*len(addresses))
	for _, member := range set.Members {
		for _, ip := range addresses {
			go func() { results <- saasProbeStoppedDomain(pending, member, ip, marker(member.Domain)) }()
		}
	}
	var first error
	for range cap(results) {
		if err := <-results; err != nil && first == nil {
			first = err
			cancel()
		}
	}
	return first
}

func saasProbeStoppedDomain(ctx context.Context, member api.TargetHandoffDomainCertificateProof, ip netip.Addr, marker string) error {
	https, closeTLS, err := saasPinnedTLSProbe(member.Domain, ip, 443, member.Leaf, nil)
	if err != nil {
		return err
	}
	defer closeTLS()
	httpTransport := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != net.JoinHostPort(member.Domain, "80") {
			return nil, errSaaSConflict
		}
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, network, net.JoinHostPort(ip.String(), "80"))
	}}
	defer httpTransport.CloseIdleConnections()
	probe := func(client *http.Client, scheme string) bool {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+"://"+member.Domain+"/", nil)
		if err != nil {
			return false
		}
		resp, err := client.Do(req)
		if err != nil {
			return false
		}
		defer resp.Body.Close()
		headers := resp.Header.Values(saasStoppedIngressHeader)
		return resp.StatusCode == http.StatusForbidden && len(headers) == 1 && headers[0] == marker && resp.Header.Get("Location") == ""
	}
	plain := &http.Client{Transport: httpTransport, Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for {
		if probe(plain, "http") && probe(https, "https") {
			return ctx.Err()
		}
		select {
		case <-ctx.Done():
			return errors.New("stopped domain group did not match the live ingress")
		case <-time.After(85 * time.Millisecond):
		}
	}
}

// The trusted executor socket admits the data stream only after checking the
// exact signed preparation, stopped bytes, DNS and staged leaves again. The
// caller holds siteMu, as with the single-domain receiver.
func (e *Engine) readStoppedDomainBinding(q SaaSTargetHandoffBinding, site model.Resource, root *os.Root) (saasTargetDomainIngressBindingRecord, string, error) {
	var binding saasTargetDomainIngressBindingRecord
	claim := q.Claim()
	requestDir, err := safePath(e.Root, filepath.Join(saasTargetDomainCertificateRoot, site.ID, claim.TargetRequest))
	if err != nil {
		return binding, "", err
	}
	workDir, err := filepath.Rel(e.Root, requestDir)
	if err != nil {
		return binding, "", err
	}
	raw, err := saasRead(root, filepath.Join(workDir, saasTargetDomainIngressBinding), 64<<10)
	if err != nil || json.Unmarshal(raw, &binding) != nil || binding.Admission.Attestation != q.Attestation || binding.Admission.MySQL != q.MySQL {
		return binding, "", errSaaSConflict
	}
	key := api.ActivationKey{Node: claim.TargetNode, Principal: q.Principal, Site: claim.Site, Request: claim.TargetRequest}
	digest, ok := binding.Set.Digest(key, binding.Admission, time.Now())
	if !ok || digest != q.Group.Set || binding.Set.Version != q.Version {
		return binding, "", errSaaSConflict
	}
	return binding, requestDir, nil
}

func (e *Engine) verifyStoppedDomainPayloadTarget(ctx context.Context, q SaaSTargetHandoffBinding, site model.Resource, root *os.Root) error {
	binding, _, err := e.readStoppedDomainBinding(q, site, root)
	if err != nil {
		return err
	}
	claim := q.Claim()
	// The panel revision in q was independently pinned at admission. The
	// executor keeps the original creation revision in its resource record.
	site.Revision = q.Version
	probe := model.Operation{Name: saasTargetHandoffDomainIngressObserve, Resource: site, Params: model.Config{
		"saasNode": claim.TargetNode, "saasPrincipal": q.Principal, "saasSite": claim.Site, "saasRequest": claim.TargetRequest,
		"saasAdmission": binding.Admission, "saasDomainCertificates": binding.Set, "saasNodeAddresses": binding.Addresses,
	}}
	out, err := e.saasTargetHandoffDomainIngressLocked(ctx, probe, func(string) {})
	if err != nil || out.String("admission_sha256") != q.Group.Admission || out.String("certificate_set_sha256") != q.Group.Set ||
		out.String("ingress_sha256") != q.Group.Ingress || out.String("state") != "ingress_stopped" {
		return errors.Join(err, errSaaSConflict)
	}
	return ctx.Err()
}
