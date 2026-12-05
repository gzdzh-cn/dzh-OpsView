package saasintegration

import (
	"encoding/json"
	"time"

	"opsview/internal/model"
)

const (
	TargetHandoffDomainRuntimeInstall = "site.saas-target-handoff-domain-runtime-install"
	TargetHandoffDomainRuntimeObserve = "site.saas-target-handoff-domain-runtime-observe"
	TargetHandoffDomainAdoptionVerify = "site.saas-target-handoff-domain-adoption-verify"
)

// Only the privately resolved original target may install a group. The
// ordinary activation and payload paths intentionally continue to reject it.
func (b TargetDomainReleaseBinding) DisabledActivation(key ActivationKey, resource string) (ActivationSpec, bool) {
	q := b.Target
	if !idPattern.MatchString(b.Receipt) || !q.IsDomainGroup() || !q.For(key, resource) {
		return ActivationSpec{}, false
	}
	spec := ActivationSpec{ResourceVersion: q.Version, Candidate: key.Request, Manifest: q.Claim().Manifest,
		TargetHandoff: b.Receipt, KeepDisabled: true}
	return spec, spec.Valid()
}

// Decode the executor's stopped installation proof before accepting a
// durable or signed observation.
func DomainRuntimeProofFromConfig(data model.Config, key ActivationKey, binding TargetDomainReleaseBinding) (TargetDomainRuntimeProof, bool) {
	out := TargetDomainRuntimeProof{ConfigHash: data.String("configHash"), Ingress: data.String("ingress_sha256"),
		Domains: data.String("domains_sha256"), Certificates: data.String("certificate_set_sha256"), Revision: data.String("active_revision"),
		PolicyVersion: data.Int("access_policy_version"), MySQLContent: data.String("mysql_content_sha256")}
	return out, out.Valid(key) && data.String("state") == "installed_disabled" && data.String("access_mode") == "disabled" &&
		data.String("target_handoff_receipt_id") == binding.Receipt && data.String("manifest_sha256") == binding.Target.Claim().Manifest &&
		out.MySQLContent == binding.Target.MySQL.Database.Content
}

// TargetDomainAdoptionBaseline is an executor-to-panel value. Certificates
// here describe actual installed leaves; the portable source domain manifest
// intentionally contains no certificate metadata.
type TargetDomainAdoptionBaseline struct {
	Proof                    TargetDomainRuntimeProof
	Aliases                  SiteAliasPlan
	PrimaryCertificate       string
	PrimaryStart, PrimaryEnd string
}

func TargetDomainAdoptionFromConfig(data model.Config, key ActivationKey, binding TargetDomainReleaseBinding, primary, task string,
	retired SourceDomainRetirementAttestation, now time.Time) (TargetDomainAdoptionBaseline, bool) {
	var out TargetDomainAdoptionBaseline
	proof, ok := DomainRuntimeProofFromConfig(data, key, binding)
	expected := TargetDomainRuntimeEvidence{Source: binding.Target.Claim(), Spec: binding.RuntimeSpec(), Proof: proof, Task: task}
	if !ok || !retired.Valid(now) || retired.Domain != expected || !data.Bool("source_retirement_verified") ||
		data.String("source_retired_at") != retired.RetiredAt {
		return out, false
	}
	raw, err := json.Marshal(data["alias_plan"])
	if err != nil || len(raw) > 32<<10 || json.Unmarshal(raw, &out.Aliases) != nil {
		return out, false
	}
	digest, valid := out.Aliases.PortableDomainDigest(primary)
	if !valid || digest != proof.Domains {
		return out, false
	}
	out.Proof = proof
	out.PrimaryCertificate = data.String("certificate_sha256")
	out.PrimaryStart, out.PrimaryEnd = data.String("certificate_not_before"), data.String("certificate_not_after")
	start, startErr := time.Parse(time.RFC3339, out.PrimaryStart)
	end, endErr := time.Parse(time.RFC3339, out.PrimaryEnd)
	if !certPattern.MatchString(out.PrimaryCertificate) || startErr != nil || endErr != nil || start.After(now) || !end.After(now) {
		return TargetDomainAdoptionBaseline{}, false
	}
	for _, alias := range out.Aliases.Bindings {
		expires, err := time.Parse(time.RFC3339, alias.CertificateEnd)
		if !certPattern.MatchString(alias.CertificateHash) || err != nil || !expires.After(now) {
			return TargetDomainAdoptionBaseline{}, false
		}
	}
	return out, true
}
