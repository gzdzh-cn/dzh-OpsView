//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"time"

	"opsview/internal/model"
	api "opsview/internal/saasintegration"
)

// Keep a generation even after the last removal. A stale restored panel
// database must not reinterpret an empty vhost as a never configured site.
type saasSecondaryRegistryState struct {
	Generation int
	Registry   saasSecondaryRegistry
}

func (s saasSecondaryRegistryState) binding(domain string) (saasSecondaryBinding, bool) {
	for _, binding := range s.Registry.Items {
		if binding.Domain == domain {
			return binding, true
		}
	}
	return saasSecondaryBinding{}, false
}

type saasSecondaryPlan struct {
	Request string
	Change  api.SiteAliasChange
	Before  saasSecondaryRegistryState
	After   saasSecondaryRegistryState
}

func saasReadSecondaryRegistry(workspace *os.Root, owner saasCandidateOwner, primary string) (saasSecondaryRegistryState, error) {
	current := saasSecondaryRegistryState{Registry: saasSecondaryRegistry{Owner: owner, Primary: primary}}
	stored, err := saasRead(workspace, saasSecondaryRegistryFile, 32<<10)
	if errors.Is(err, os.ErrNotExist) {
		return current, nil
	}
	if err != nil || json.Unmarshal(stored, &current) != nil || current.Registry.Owner != owner ||
		current.Registry.Primary != primary && len(current.Registry.Items) != 0 || !current.Registry.valid() ||
		current.Generation < 1 || current.Generation > math.MaxInt32 {
		return current, errors.Join(err, errSaaSConflict)
	}
	for i, x := range current.Registry.Items {
		if x.Version > current.Generation || i > 0 && current.Registry.Items[i-1].Domain >= x.Domain {
			return current, errSaaSConflict
		}
	}
	// With no secondary entries a successful canonical rename does not
	// reset the historical alias counter.
	current.Registry.Primary = primary
	return current, nil
}

func (s saasSecondaryRegistryState) matches(plan api.SiteAliasPlan) bool {
	if !s.Registry.valid() || s.Generation != plan.Generation || len(s.Registry.Items) != len(plan.Bindings) {
		return false
	}
	for i, x := range s.Registry.Items {
		if plan.Bindings[i] != (api.SiteAliasBinding{Domain: x.Domain, Version: x.Version, RedirectHTTP: x.Redirect,
			CertificateHash: x.Certificate.Fingerprint, CertificateEnd: x.Certificate.NotAfter}) {
			return false
		}
	}
	return true
}

func (s saasSecondaryRegistryState) matchesActivation(plans []api.SiteAliasPlan) bool {
	if len(plans) == 0 {
		return s.Generation == 0 && len(s.Registry.Items) == 0
	}
	return len(plans) == 1 && s.matches(plans[0])
}

func saasNextSecondaryState(before saasSecondaryRegistryState, change api.SiteAliasChange, installed saasSecondaryBinding) (saasSecondaryRegistryState, error) {
	after := before
	after.Generation++
	after.Registry.Items = slices.Clone(before.Registry.Items)
	previous := slices.IndexFunc(after.Registry.Items, func(x saasSecondaryBinding) bool { return x.Domain == change.Previous })
	if change.Previous != "" {
		if previous < 0 || after.Registry.Items[previous].Version != change.BindingVersion {
			return after, errSaaSConflict
		}
		if change.Previous == change.Domain {
			old := after.Registry.Items[previous]
			if change.RenewSHA == "" {
				installed = old
				if old.Redirect == change.RedirectHTTP {
					return after, errSaaSConflict
				}
			} else if old.Redirect != change.RedirectHTTP || old.Certificate.Fingerprint != change.RenewSHA ||
				installed.CertificateRequest == old.CertificateRequest ||
				!change.AcceptsRenewal(old.Certificate.NotAfter, installed.Certificate.Fingerprint, installed.Certificate.NotAfter) {
				return after, errSaaSConflict
			}
		}
		after.Registry.Items = slices.Delete(after.Registry.Items, previous, previous+1)
	}
	if change.Domain != "" {
		if installed.Domain != change.Domain {
			return after, errSaaSConflict
		}
		installed.Version, installed.Redirect = after.Generation, change.RedirectHTTP
		after.Registry.Items = append(after.Registry.Items, installed)
	}
	slices.SortFunc(after.Registry.Items, func(a, b saasSecondaryBinding) int { return strings.Compare(a.Domain, b.Domain) })
	if !after.Registry.valid() {
		return after, errSaaSConflict
	}
	return after, nil
}

func (e *Engine) saasRunSecondaryChange(ctx context.Context, op model.Operation, log func(string)) (model.Config, error) {
	e.siteMu.Lock()
	defer e.siteMu.Unlock()
	ref, p := op.Resource, op.Params
	key := api.ActivationKey{Node: p.String("saasNode"), Principal: p.String("saasPrincipal"), Site: p.String("saasSite"), Request: p.String("saasRequest")}
	spec := api.SiteAliasChange{Version: ref.Revision, Active: p.String("saasExpected"), Manifest: p.String("saasManifest"),
		Previous: p.String("oldAlias"), Domain: p.String("newAlias"), BindingVersion: p.Int("bindingVersion"), RedirectHTTP: p.Bool("aliasRedirectHTTPS"), RenewSHA: p.String("aliasRenewSHA")}
	primary := api.DomainChangeSpec{Version: spec.Version, Active: spec.Active, Manifest: spec.Manifest, Domain: ref.Config.String("domains")}
	addresses, err := saasOperationAddresses(p)
	var db api.SiteAliasPlan
	raw, encodingErr := json.Marshal(p["aliasPlan"])
	if err != nil || encodingErr != nil || len(raw) > 32<<10 || bytes.Equal(raw, []byte("null")) ||
		json.Unmarshal(raw, &db) != nil || db.Generation < 0 || db.Generation >= math.MaxInt32 ||
		!key.Valid() || !spec.Valid() || !primary.Valid() || key.Request == spec.Active || spec.Previous == primary.Domain || spec.Domain == primary.Domain ||
		!saasID.MatchString(ref.ID) || !saasID.MatchString(ref.Config.String("instanceId")) || !saasDigest.MatchString(ref.Config.String("configHash")) ||
		ref.Kind != "site" || ref.Status != "ready" || ref.Config.String("saasManagedRevision") != spec.Active {
		return nil, errSaaSConflict
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if spec.Domain != "" {
		if _, err := api.VerifyIngressDNS(ctx, net.DefaultResolver, spec.Domain, addresses); err != nil {
			return saasDomainStageResult("blocked", "DNS_NOT_READY"), nil
		}
	}
	instance, err := e.load(ref.Config.String("instanceId"))
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(e.Root)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	open := func(rel string) (*os.Root, error) {
		path, err := safePath(e.Root, rel)
		if err != nil {
			return nil, err
		}
		return os.OpenRoot(path)
	}
	managed, err := open(filepath.Join("saas-managed", ref.ID))
	if err != nil {
		return nil, err
	}
	defer managed.Close()
	ingress, err := open(filepath.Join("instances", instance.ID, "conf", "sites"))
	if err != nil {
		return nil, err
	}
	defer ingress.Close()
	owner := saasCandidateOwner{Node: key.Node, Principal: key.Principal, Site: key.Site, Resource: ref.ID}
	active, err := saasReadSecondaryPrimaryBaseline(managed, ref, owner, primary)
	if err != nil {
		return nil, err
	}
	st, err := managed.Lstat("policy.json")
	if err != nil {
		return nil, err
	}
	gid := int(st.Sys().(*syscall.Stat_t).Gid)
	if !saasManagedFile(managed, "policy.json", gid) {
		return nil, errSaaSConflict
	}
	layout, err := saasLoadLayout(managed, spec.Manifest)
	if err != nil || layout.Runtime == nil {
		return nil, errors.Join(errSaaSConflict, err)
	}
	base := filepath.Join("versions", spec.Manifest)
	data, err := saasRead(managed, filepath.Join(base, "runtime.json"), layout.Runtime.Size)
	if err != nil || saasHash(data) != layout.Runtime.SHA256 {
		return nil, errors.Join(errSaaSConflict, err)
	}
	def, err := layout.decodeRuntime(data, key.Site)
	if err != nil {
		return nil, err
	}
	render := func(s saasSecondaryRegistryState) (saasSecondarySnapshot, error) {
		return s.Registry.renderWithPrevious(e, layout, filepath.Join(managed.Name(), base),
			filepath.Join(saasManagedSocketDir(e.Root, ref.ID, spec.Manifest), "site.sock"), def, active.Version, addresses, spec.Previous, spec.RenewSHA)
	}
	current, err := saasReadSecondaryRegistry(managed, owner, primary.Domain)
	if err != nil {
		return nil, err
	}
	proveBefore := func() error {
		if !current.matches(db) {
			return errSaaSConflict
		}
		if _, err := managed.Lstat(saasSecondaryPending); !errors.Is(err, os.ErrNotExist) {
			return errSaaSConflict
		}
		before, err := render(current)
		live, configErr := saasRead(ingress, ref.ID+".conf", 16<<20)
		main, secondary, splitErr := saasSplitIngress(live)
		if err != nil || configErr != nil || splitErr != nil || saasHash(main) != active.ConfigHash ||
			!bytes.Equal(secondary, before.Conf) || saasCheckSecondaryGrant(managed, before.Grant, gid) != nil {
			return errors.Join(errSaaSConflict, err, configErr, splitErr)
		}

		return nil
	}
	previousBinding := func() (saasSecondaryBinding, error) {
		old, ok := current.binding(spec.Previous)
		if !ok || old.Version != spec.BindingVersion || old.Redirect != spec.RedirectHTTP ||
			spec.RenewSHA == "" || old.Certificate.Fingerprint != spec.RenewSHA {
			return saasSecondaryBinding{}, errSaaSConflict
		}
		return old, nil
	}
	verifyLive := func() error {
		bound, stop := context.WithTimeout(ctx, 8*time.Second)
		defer stop()
		if _, err := e.saasVerifyManagedLive(bound, ref, active, addresses); err != nil {
			return err
		}
		return e.saasProbeSecondaryPolicyWithPrevious(bound, managed, current, active.Version, addresses, "enabled", spec.Previous, spec.RenewSHA)
	}
	if op.Name == saasSecondaryRenewalCheck {
		if _, err := previousBinding(); err != nil {
			return nil, err
		}
		if err := proveBefore(); err != nil {
			return nil, err
		}
		if err := verifyLive(); err != nil {
			return nil, err
		}
		return model.Config{"state": "verified", "active_revision": spec.Active, "active_manifest_sha256": spec.Manifest,
			"primary_hash": active.ConfigHash, "certificate_sha256": spec.RenewSHA}, ctx.Err()
	}
	workRel := saasSecondaryOrderPath(ref.ID, key.Request)
	for _, dir := range []string{"saas-secondary-changes", filepath.Dir(workRel), workRel} {
		if err := saasMkdir(root, dir, 0700); err != nil {
			return nil, err
		}
	}
	work, err := open(workRel)
	if err != nil {
		return nil, err
	}
	defer work.Close()
	var plan saasSecondaryPlan
	const planName = "binding-plan.json"
	body, planErr := saasRead(work, planName, 64<<10)
	if planErr == nil {
		planErr = json.Unmarshal(body, &plan)
	}
	if errors.Is(planErr, os.ErrNotExist) {
		if err := proveBefore(); err != nil {
			return nil, err
		}
		var installed saasSecondaryBinding
		if spec.RenewSHA != "" {
			old, err := previousBinding()
			if err != nil {
				return nil, err
			}
			installed, err = e.saasRenewSecondaryCertificate(ctx, ref, active, key, spec, old, work, addresses, p.String("acmeContact"), verifyLive, log)
			if err != nil {
				return nil, err
			}
		} else if spec.Domain != "" && spec.Domain != spec.Previous {
			staged, err := e.saasStageSecondaryCertificateLocked(ctx, op, log)
			if err != nil || staged.String("state") != "certificate_staged" || staged.String("request_id") != key.Request {
				return staged, err
			}
			installed, err = e.saasInstallSecondaryCertificate(ref, active, key, spec, work, ingress, staged.String("certificate_sha256"))
			if err != nil {
				return nil, err
			}
		}
		after, err := saasNextSecondaryState(current, spec, installed)
		if err != nil {
			return nil, err
		}
		plan = saasSecondaryPlan{Request: key.Request, Change: spec, Before: current, After: after}
		if err := saasJSON(work, planName, plan); err != nil {
			return nil, err
		}
	} else if planErr != nil || plan.Request != key.Request || plan.Change != spec || !plan.Before.matches(db) ||
		plan.Before.Registry.Owner != owner || plan.Before.Registry.Primary != primary.Domain ||
		(!reflect.DeepEqual(current, plan.Before) && !reflect.DeepEqual(current, plan.After)) {
		return nil, errors.Join(errSaaSConflict, planErr)
	}
	var installed saasSecondaryBinding
	if spec.Domain != "" && (spec.Domain != spec.Previous || spec.RenewSHA != "") {
		i := slices.IndexFunc(plan.After.Registry.Items, func(x saasSecondaryBinding) bool { return x.Domain == spec.Domain })
		if i < 0 || plan.After.Registry.Items[i].CertificateRequest != key.Request {
			return nil, errSaaSConflict
		}
		installed = plan.After.Registry.Items[i]
	}
	expected, err := saasNextSecondaryState(plan.Before, spec, installed)
	if err != nil || !reflect.DeepEqual(expected, plan.After) {
		return nil, errors.Join(errSaaSConflict, err)
	}
	before, err := render(plan.Before)
	if err != nil {
		return nil, err
	}
	after, err := render(plan.After)
	if err != nil {
		return nil, err
	}
	probe := func(ctx context.Context, useAfter bool) error {
		web, stop := context.WithTimeout(ctx, saasSecondaryHTTPSBudget)
		defer stop()
		phase := "original"
		if useAfter {
			phase = "candidate"
		}
		if _, err := e.saasVerifyManagedLive(web, ref, active, addresses); err != nil {
			log("SaaS secondary " + phase + " primary ingress verification failed")
			return err
		}
		target, removed := plan.Before, spec.Domain
		if useAfter {
			if spec.Domain != "" {
				if _, err := api.VerifyIngressDNS(web, net.DefaultResolver, spec.Domain, addresses); err != nil {
					log("SaaS secondary candidate DNS verification failed")
					return api.ErrDomainDNS
				}
			}
			target, removed = plan.After, spec.Previous
		}
		historical := spec.RenewSHA
		if useAfter {
			historical = ""
		}
		if err := e.saasProbeSecondaryPolicyWithPrevious(web, managed, target, active.Version, addresses, "enabled", spec.Previous, historical); err != nil {
			log("SaaS secondary " + phase + " alias ingress verification failed")
			return err
		}
		stop()
		if removed != "" && spec.Previous != spec.Domain {
			marker := removed
			if instance.Config.String("software") != "caddy" {
				marker = "server_name " + removed + ";"
			}
			if err := e.saasDrainReclaimWebWithin(ctx, instance, []string{marker}, saasSecondaryDrainBudget); err != nil {
				log("SaaS secondary " + phase + " retired ingress drain verification failed")
				return err
			}
		}
		return nil
	}
	change := saasSecondarySwitch{Owner: owner, Instance: instance.ID, Request: key.Request, Primary: primary.Domain,
		PrimaryHash: active.ConfigHash, Publication: active.Version, Before: before.digest(), After: after.digest()}
	state, err := e.saasSwitchSecondaryIngress(ctx, managed, work, ingress, instance, gid, change, before, after, probe, log)
	if err != nil {
		return nil, err
	}
	result := model.Config{"state": state, "request_id": key.Request, "result_version": plan.After.Generation,
		"primary_hash": active.ConfigHash, "active_revision": spec.Active, "active_manifest_sha256": spec.Manifest,
		"previous_domain": spec.Previous, "domain": spec.Domain, "redirect_http": spec.RedirectHTTP}
	if state == "rolled_back" && reflect.DeepEqual(current, plan.Before) {
		return result, nil
	}
	if state != "active" || ctx.Err() != nil {
		return nil, errors.Join(errSaaSConflict, ctx.Err())
	}
	if !reflect.DeepEqual(current, plan.After) {
		if err := saasJSON(managed, saasSecondaryRegistryFile, plan.After); err != nil {
			return nil, err
		}
	}
	result["previous_removed"] = spec.Previous != "" && spec.Previous != spec.Domain
	for _, binding := range plan.After.Registry.Items {
		if binding.Domain == spec.Domain {
			result["ingress_hash"] = change.After.Conf
			result["certificate_sha256"] = binding.Certificate.Fingerprint
			result["certificate_not_after"] = binding.Certificate.NotAfter
			break
		}
	}
	return result, nil
}
