package saasintegration

import "time"

// The registration receipt is historical. Verified is set exclusively after
// an independent check of the still-disabled adopted revision.
type TargetDomainAdoptionReceipt struct {
	Node          string                      `json:"node_id"`
	Site          string                      `json:"site_id"`
	Request       string                      `json:"request_id"`
	State         string                      `json:"state"`
	Version       int                         `json:"resource_version"`
	Installation  TargetDomainRuntimeEvidence `json:"domain_installation"`
	SourceRetired string                      `json:"source_retired_at"`
	Verified      bool                        `json:"verified,omitempty"`
}

func (r TargetDomainAdoptionReceipt) Valid(key ActivationKey) bool {
	p := r.Installation
	retired, retireErr := time.Parse(time.RFC3339Nano, r.SourceRetired)
	sealed, sealErr := time.Parse(time.RFC3339Nano, p.Source.SealedAt)
	return key.Valid() && r.Node == key.Node && r.Site == key.Site && r.Request == key.Request && r.State == "registered_disabled" &&
		p.Valid() && p.Source.TargetNode == key.Node && p.Source.Site == key.Site && p.Source.TargetRequest == key.Request &&
		r.Version == p.Spec.Version+1 && retireErr == nil && sealErr == nil && !retired.Before(sealed) &&
		retired.UTC().Format(time.RFC3339Nano) == r.SourceRetired
}
