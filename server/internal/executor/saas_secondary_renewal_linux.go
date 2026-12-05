//go:build linux

package executor

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"opsview/internal/model"
	api "opsview/internal/saasintegration"
)

const (
	saasSecondaryRenewalPrepared = "次要域名续期原请求已登记"
	saasSecondaryRenewalIssued   = "次要域名新证书已写入私有目录"
)

type saasSecondaryRenewalOrder struct {
	Key                                          api.ActivationKey
	Change                                       api.SiteAliasChange
	Old                                          saasSecondaryBinding
	Resource, Instance, PrimaryHash, PrimaryLeaf string
}

// Renewal uses the existing vhost's challenge directory. A second vhost
// for the same name could shadow the live site or fail nginx validation.
func (e *Engine) saasRenewSecondaryCertificate(ctx context.Context, ref model.Resource, active saasManagedActive,
	key api.ActivationKey, change api.SiteAliasChange, previous saasSecondaryBinding, work *os.Root,
	addresses []netip.Addr, contact string, verify func() error, log func(string)) (saasSecondaryBinding, error) {
	var none saasSecondaryBinding
	if !key.Valid() || !change.Valid() || change.RenewSHA == "" || previous.Certificate.Fingerprint != change.RenewSHA ||
		previous.Domain != change.Domain || previous.CertificateRequest == key.Request || !api.ValidACMEContact(contact) {
		return none, errSaaSConflict
	}
	if err := ctx.Err(); err != nil {
		return none, err
	}
	oldDir, err := saasSecondaryCertificateDirectory(e.Root, ref.ID, previous.CertificateRequest)
	if err != nil {
		return none, err
	}
	oldRoot, err := os.OpenRoot(oldDir)
	if err != nil {
		return none, err
	}
	defer oldRoot.Close()
	old, _, err := saasReadPreviousCertificateProof(oldRoot, change.Domain, change.RenewSHA)
	if err != nil || old != previous.Certificate {
		return none, errors.Join(errSaaSConflict, err)
	}
	if err := verify(); err != nil {
		return none, err
	}

	const challenge = "acme/.well-known/acme-challenge"
	const orderFile = "secondary-renewal-order.json"
	const submittedFile = "secondary-renewal-submitted.json"
	const issuedFile = "secondary-renewal-issued.json"
	want := saasSecondaryRenewalOrder{Key: key, Change: change, Old: previous, Resource: ref.ID,
		Instance: ref.Config.String("instanceId"), PrimaryHash: active.ConfigHash, PrimaryLeaf: active.Certificate}
	var order saasSecondaryRenewalOrder
	switch err := saasLoad(work, orderFile, &order); {
	case errors.Is(err, os.ErrNotExist):
		for _, name := range []string{"cert", submittedFile, issuedFile} {
			if _, err := work.Lstat(name); !errors.Is(err, os.ErrNotExist) {
				return none, errSaaSConflict
			}
		}
		if err := saasJSON(work, orderFile, want); err != nil {
			return none, err
		}
		log(saasSecondaryRenewalPrepared)
	case err != nil || order != want:
		return none, errors.Join(errSaaSConflict, err)
	}

	var submitted string
	switch err := saasLoad(work, submittedFile, &submitted); {
	case errors.Is(err, os.ErrNotExist):
		for _, name := range []string{"cert/fullchain.pem", "cert/key.pem", issuedFile} {
			if _, err := work.Lstat(name); !errors.Is(err, os.ErrNotExist) {
				return none, errSaaSConflict
			}
		}
		if err := saasProbeChallengeRoot(ctx, oldRoot, challenge, change.Domain, addresses); err != nil {
			return none, err
		}
		if err := saasMkdir(work, "cert", 0700); err != nil {
			return none, err
		}
		if err := ctx.Err(); err != nil {
			return none, err
		}
		if err := saasJSON(work, submittedFile, key.Request); err != nil {
			return none, err
		}
		issue := ref
		issue.Config = model.Config{"domains": change.Domain, "email": contact, "acceptACMETerms": true}
		provider := saasCheckedWebroot{webroot{filepath.Join(oldDir, challenge)}, ctx, change.Domain, addresses}
		if err := e.issueCertificateProvider(ctx, issue, work.Name(), provider); err != nil {
			return none, errors.New("secondary ACME issuance unconfirmed")
		}
		log(saasSecondaryRenewalIssued)
	case err != nil || submitted != key.Request:
		return none, errors.Join(errSaaSConflict, err)
	}

	proof, err := saasReadCertificateDirectoryProof(work, "cert", change.Domain, 5*time.Minute)
	if err != nil || !change.AcceptsRenewal(previous.Certificate.NotAfter, proof.Fingerprint, proof.NotAfter) {
		// The original order may already have reached the CA. Reconcile its
		// staged files; do not silently create another order on explicit retry.
		return none, errors.Join(errors.New("secondary ACME issuance unconfirmed"), err)
	}
	bundle, err := saasReadCertificateBundle(work, "cert")
	if err != nil {
		return none, err
	}
	receipt := saasRenewCertificateIssue{Bundle: bundle, Proof: proof}
	var recorded saasRenewCertificateIssue
	switch err := saasLoad(work, issuedFile, &recorded); {
	case errors.Is(err, os.ErrNotExist):
		if err := saasJSON(work, issuedFile, receipt); err != nil {
			return none, err
		}
	case err != nil || recorded != receipt:
		return none, errors.Join(errSaaSConflict, err)
	}
	dir, err := saasSecondaryCertificateDirectory(e.Root, ref.ID, key.Request)
	if err != nil {
		return none, err
	}
	if err := ctx.Err(); err != nil {
		return none, err
	}
	if _, err := e.saasInstallIsolatedCertificate(dir, change.Domain, work, proof); err != nil {
		return none, err
	}
	return saasSecondaryBinding{Domain: change.Domain, CertificateRequest: key.Request, Certificate: proof, Redirect: change.RedirectHTTP}, nil
}
