//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"time"

	"opsview/internal/dao"
	"opsview/internal/model"
	"opsview/internal/saasintegration"
	"opsview/internal/saasruntime"
)

const saasSitePolicyProbeComplete = "SaaS site policy verified at installed entry"

type saasPolicyChange struct {
	Owner         saasCandidateOwner
	Request       string
	Spec          saasintegration.SitePolicySpec
	Before, After string
}

func saasPolicyFileMode(p saasruntime.LocalPolicy) string {
	switch {
	case !p.Policy.Enabled && !p.Policy.Closed:
		return "disabled"
	case p.Policy.Enabled && p.Policy.Closed:
		return "maintenance"
	case p.Policy.Enabled && !p.Policy.Closed:
		return "enabled"
	default:
		return ""
	}
}

func (e *Engine) saasSitePolicy(ctx context.Context, op model.Operation, log func(string)) (model.Config, error) {
	e.siteMu.Lock()
	defer e.siteMu.Unlock()
	return e.saasSitePolicyLocked(ctx, op, log)
}

func (e *Engine) saasSitePolicyLocked(ctx context.Context, op model.Operation, log func(string)) (model.Config, error) {
	ref, p := op.Resource, op.Params
	key := saasintegration.ProvisionKey{Node: p.String("saasNode"), Principal: p.String("saasPrincipal"), Site: p.String("saasSite")}
	request := p.String("saasRequest")
	write := op.Name == saasSitePolicyApply
	if !saasID.MatchString(key.Node) || !saasID.MatchString(key.Principal) || !saasID.MatchString(key.Site) || !saasID.MatchString(ref.ID) || (write && !saasID.MatchString(request)) {
		return nil, errSaaSConflict
	}
	base := saasintegration.SitePolicySpec{ResourceVersion: ref.Revision, PolicyVersion: dao.SitePolicyVersion(ref),
		Installed: ref.Config.String("saasManagedRevision"), Mode: dao.SitePolicyMode(ref)}
	want := base
	if write {
		want.Mode = p.String("policyMode")
		want.Settings = saasintegration.SiteEditFields{Name: p.String("editName"), Note: p.String("editNote"), ExpiresAt: p.String("editExpiresAt")}
		if p.String("installedRevision") != base.Installed || p.Int("basePolicyVersion") != base.PolicyVersion {
			return nil, errSaaSConflict
		}
	}
	if base.Installed == "" && (write && want.ValidEdit() && want.Mode == "prepared" || !write && p.Bool("observeSiteEdit")) {
		return e.saasEditPreparedSite(ctx, op, want, write, log)
	}
	if !base.Valid() || !want.ValidTask() || want.Edit() && want.Mode != base.Mode {
		return nil, errSaaSConflict
	}
	addresses, err := saasOperationAddresses(p)
	if err != nil {
		return nil, err
	}
	local, err := e.load(ref.ID)
	if err != nil {
		return nil, err
	}
	resolverRef := ref
	desired := ref
	if want.Edit() {
		desired = saasEditorResource(ref, want.Settings)
		if !saasSameEditableFields(local, ref) && (!saasSameEditableFields(local, desired) || local.Config.String("saasLastSiteEdit") != request) {
			return nil, errSaaSConflict
		}
		if local.Config.String("expiresAt") != ref.Config.String("expiresAt") {
			resolverRef = desired
		}
	} else if !saasSameEditableFields(local, ref) {
		return nil, fmt.Errorf("site policy editable fields drift: %w", errSaaSConflict)
	}
	target, err := e.saasResolveManagedTargetWithExpiry(ctx, resolverRef, addresses, net.DefaultResolver, nil, true)
	if err != nil {
		return nil, err
	}
	dir, err := safePath(e.Root, filepath.Join("saas-managed", ref.ID))
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	info, err := root.Stat(".")
	if err != nil {
		return nil, err
	}
	gid := int(info.Sys().(*syscall.Stat_t).Gid)
	if err := saasCheckManagedDir(root, ".", 0, gid, 0751); err != nil {
		return nil, err
	}
	if _, err := root.Lstat("pending-ingress.json"); !errors.Is(err, os.ErrNotExist) {
		return nil, errSaaSConflict
	}
	owner := saasCandidateOwner{Node: key.Node, Principal: key.Principal, Site: key.Site, Resource: ref.ID}
	var stored saasCandidateOwner
	var active saasManagedActive
	if err := saasLoad(root, "owner.json", &stored); err != nil || stored != owner {
		return nil, errSaaSConflict
	}
	if err := saasLoad(root, "active.json", &active); err != nil || active.Owner != owner ||
		active.Version.Revision != base.Installed || active.ConfigHash != ref.Config.String("configHash") || active.Certificate != target.Certificate {
		return nil, errSaaSConflict
	}
	versionRoot, layout, err := saasManagedRollbackSource(dir, active.Version.Revision, active.Version.Manifest, ref.ID, target.Instance.ID)
	if err != nil {
		return nil, err
	}
	defer versionRoot.Close()
	if err := saasCheckVersion(ctx, versionRoot, active.Version.Manifest, layout); err != nil {
		return nil, err
	}
	registry, err := saasActivationSecondaryRegistry(root, owner, target.Domain)
	if err != nil {
		return nil, err
	}
	// Listener families are part of the node's registered ingress.
	// An A-only primary does not eliminate IPv6 listeners for its aliases.
	secondary, err := e.saasSecondaryForRelease(ctx, root, registry, active.Version, addresses)
	if err != nil {
		return nil, err
	}
	checkIngress := func() error {
		fs, err := os.OpenRoot(e.Root)
		if err != nil {
			return err
		}
		defer fs.Close()
		b, err := saasRead(fs, filepath.Join("instances", target.Instance.ID, "conf", "sites", ref.ID+".conf"), 16<<20)
		canonical, aliases, splitErr := saasSplitIngress(b)
		if err != nil || splitErr != nil || saasHash(canonical) != active.ConfigHash || !bytes.Equal(aliases, secondary.Conf) ||
			saasCheckSecondaryGrant(root, secondary.Grant, gid) != nil {
			return errSaaSConflict
		}
		return ctx.Err()
	}
	if err := checkIngress(); err != nil {
		return nil, fmt.Errorf("site policy ingress drift: %w", err)
	}
	oldBytes, err := saasRead(root, "policy.json", 64<<10)
	var policy saasruntime.LocalPolicy
	if err != nil || !saasManagedFile(root, "policy.json", gid) || json.Unmarshal(oldBytes, &policy) != nil ||
		policy.Policy.Site != key.Site || !slices.Equal(policy.Policy.Authorities, []string{target.Domain}) || !policy.Policy.ContentEnabled {
		return nil, fmt.Errorf("site policy file identity drift: %w", errSaaSConflict)
	}
	initial, err := saasInitialManagedPolicy(ref, key.Site, target.Domain)
	if err != nil ||
		policy.Policy.FormsEnabled != initial.Policy.FormsEnabled || policy.Policy.ClosedText != initial.Policy.ClosedText {
		return nil, errSaaSConflict
	}
	expected, err := saasInitialManagedPolicy(desired, key.Site, target.Domain)
	if err != nil {
		return nil, err
	}
	oldDigest := saasHash(oldBytes)
	digest := oldDigest
	registeredDigest := ref.Config.String("saasPolicyDigest")
	initialBytes, err := json.Marshal(initial)
	if err != nil {
		return nil, err
	}
	initDigest := saasHash(initialBytes)
	if base.PolicyVersion == dao.SiteInitialPolicyVersion(ref) && registeredDigest == "" {
		registeredDigest = initDigest
	}
	baseMatches := policy.Version == uint64(base.PolicyVersion) && saasPolicyFileMode(policy) == base.Mode && registeredDigest == oldDigest &&
		policy.Policy.Name == initial.Policy.Name && policy.Policy.Expires.Equal(initial.Policy.Expires)
	if !write && !baseMatches {
		return nil, fmt.Errorf("site policy baseline drift: %w", errSaaSConflict)
	}
	if write {
		// Restored sites remain disabled. Validate their external resources
		// before a policy change can expose the original release again.
		now := time.Now()
		if want.Mode == "enabled" && expected.Policy.Expires.After(now) &&
			(base.Mode != "enabled" || !initial.Policy.Expires.After(now)) {
			if err := saasCheckCDN(ctx, owner.Site, layout); err != nil {
				return nil, err
			}
		}
		if err := saasMkdir(root, "policy-requests", 0700); err != nil {
			return nil, err
		}
		name := "policy-requests/" + request + ".json"
		journal := saasPolicyChange{Owner: owner, Request: request, Spec: want}
		var previous saasPolicyChange
		loadErr := saasLoad(root, name, &previous)
		if baseMatches {
			if !saasSameEditableFields(local, ref) {
				return nil, errSaaSConflict
			}
			policy.Version++
			policy.Policy.Enabled = want.Mode != "disabled"
			policy.Policy.Closed = want.Mode == "maintenance"
			policy.Policy.Name, policy.Policy.Expires = expected.Policy.Name, expected.Policy.Expires
			replacement, err := json.Marshal(policy)
			if err != nil {
				return nil, err
			}
			journal.Before, journal.After = oldDigest, saasHash(replacement)
			if errors.Is(loadErr, os.ErrNotExist) {
				if err := saasJSON(root, name, journal); err != nil {
					return nil, err
				}
			} else if loadErr != nil || previous != journal {
				return nil, errSaaSConflict
			}
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if err := saasReplaceManagedFile(root, "policy.json", replacement, gid, journal.Before); err != nil {
				return nil, err
			}
			digest = journal.After
		} else {
			if loadErr != nil || previous.Owner != owner || previous.Request != request || previous.Spec != want ||
				!saasDigest.MatchString(previous.Before) || previous.Before != registeredDigest ||
				previous.After != oldDigest || policy.Version != uint64(want.PolicyVersion+1) || saasPolicyFileMode(policy) != want.Mode ||
				policy.Policy.Name != expected.Policy.Name || !policy.Policy.Expires.Equal(expected.Policy.Expires) {
				return nil, fmt.Errorf("site policy request cannot reconcile baseline: %w", errSaaSConflict)
			}
		}
	}
	effective := want.Mode
	if effective != "disabled" && !policy.Policy.Expires.After(time.Now()) {
		effective = "expired"
	}
	diag, err := e.saasManagedDiagnostic(ctx, ref.ID, target.Domain, active, layout)
	if err != nil || diag.PolicyDigest != digest || diag.Policy != effective || diag.PolicyVersion != policy.Version {
		return nil, fmt.Errorf("site policy runtime diagnostic mismatch: %w", errors.Join(errSaaSConflict, err))
	}
	if effective == "enabled" {
		err = saasProbeManagedHTTPS(ctx, owner.Site, target.Domain, 443, target.Addresses, target.Certificate, nil, active.Version, layout)
	} else {
		err = saasProbeRestrictedPolicy(ctx, target, active.Version, effective)
	}
	if err != nil {
		return nil, err
	}
	if len(registry.Registry.Items) != 0 {
		bound, stop := context.WithTimeout(ctx, 10*time.Second)
		defer stop()
		if err := e.saasProbePublicSecondaries(bound, root, registry, active.Version, addresses, effective); err != nil {
			return nil, err
		}
	}
	if err := checkIngress(); err != nil {
		return nil, err
	}
	finalBytes, err := saasRead(root, "policy.json", 64<<10)
	if err != nil || saasHash(finalBytes) != digest || !saasManagedFile(root, "policy.json", gid) {
		return nil, errSaaSConflict
	}
	if write {
		if want.Edit() {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			after := saasEditorResource(local, want.Settings)
			after.Config["saasLastSiteEdit"] = request
			if err := e.save(after); err != nil {
				return nil, err
			}
		}
		log(saasSitePolicyProbeComplete)
	}
	return model.Config{"installed_revision": active.Version.Revision, "policy_version": int(policy.Version), "policy_sha256": digest,
		"mode": want.Mode, "effective_mode": effective}, ctx.Err()
}

func saasProbeRestrictedPolicy(ctx context.Context, target saasManagedTarget, revision saasActivated, mode string) error {
	for _, ip := range target.Addresses {
		client, closeProbe, err := saasPinnedTLSProbeAt(target.Domain, ip, 443, target.Certificate, nil, target.HistoricalTLS)
		if err != nil {
			return err
		}
		err = func() error {
			defer closeProbe()
			for _, ua := range []string{"Mozilla/5.0", "Mozilla/5.0 (iPhone; Mobile)"} {
				req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+target.Domain+"/", nil)
				if err != nil {
					return err
				}
				req.Header.Set("User-Agent", ua)
				resp, err := client.Do(req)
				if err != nil {
					return err
				}
				body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
				resp.Body.Close()
				if err != nil {
					return err
				}
				switch mode {
				case "disabled":
					if resp.StatusCode == http.StatusForbidden && bytes.Equal(body, []byte("SITE_DISABLED\n")) {
						continue
					}
				case "maintenance":
					if resp.StatusCode == http.StatusOK && resp.Header.Get("X-OpsView-Revision") == revision.Revision &&
						bytes.HasPrefix(body, []byte("<!doctype html><meta charset=utf-8><title>网站暂时关闭</title><h1>网站暂时关闭</h1><p>")) &&
						bytes.HasSuffix(body, []byte("</p>")) {
						continue
					}
				case "expired":
					if resp.StatusCode == http.StatusMovedPermanently && resp.Header.Get("X-OpsView-Revision") == revision.Revision &&
						resp.Header.Get("Location") == "/__site/expired" {
						continue
					}
				}
				return errors.New("installed HTTPS entry did not apply the requested policy")
			}
			return nil
		}()
		if err != nil {
			return err
		}
	}
	return ctx.Err()
}
