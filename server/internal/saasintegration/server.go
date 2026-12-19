// Package saasintegration exposes the machine-only OpsView control surface.
// It is mounted on a dedicated TLS listener, never on the browser panel.
package saasintegration

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"
)

const prefix = "/api/v1/integrations/saas/"

var (
	idPattern   = regexp.MustCompile("^[a-f0-9]{32}$")
	certPattern = regexp.MustCompile("^[a-f0-9]{64}$")
)

//go:embed openapi.json
var spec []byte

type Instance struct {
	ID       string `json:"id"`
	Status   string `json:"registration_status"`
	Revision int    `json:"resource_version,omitempty"`
}

type Node struct {
	ID                  string                  `json:"node_id"`
	APIVersion          int                     `json:"api_version"`
	OpsViewVersion      string                  `json:"opsview_version"`
	Capabilities        []string                `json:"capabilities"`
	PairingBinding      string                  `json:"pairing_binding,omitempty"`
	WebServer           string                  `json:"web_server,omitempty"`
	WebServerID         string                  `json:"web_server_id,omitempty"`
	WebServerRevision   int                     `json:"web_server_revision,omitempty"`
	WebServerStatus     string                  `json:"web_server_status,omitempty"`
	EnvironmentRequired bool                    `json:"environment_required,omitempty"`
	WebServerRuntime    string                  `json:"web_server_runtime,omitempty"`
	Nginx               *Instance               `json:"nginx"`
	NginxRuntime        string                  `json:"nginx_runtime,omitempty"`
	Certificates        *NodeCertificateSummary `json:"certificate_summary,omitempty"`
	MySQL               []Instance              `json:"mysql"`
	DiskAvailable       *uint64                 `json:"disk_available_bytes"`
}

type access struct {
	AutomaticDomains     bool                      `json:"automatic_domains,omitempty"`
	Binding              string                    `json:"enrollment_binding,omitempty"`
	Principal            string                    `json:"principal"`
	Scopes               []string                  `json:"scopes"`
	MySQL                []string                  `json:"mysql_instances"`
	MySQLHandoffSources  []MySQLHandoffSourceGrant `json:"mysql_handoff_sources"`
	ReleaseSites         []string                  `json:"release_sites"`
	ReleaseOwnedSites    bool                      `json:"release_owned_sites"`
	ManagedSites         map[string]string         `json:"managed_sites"`
	ProvisionSites       []string                  `json:"provision_sites"`
	ProvisionAutoEnroll  bool                      `json:"provision_auto_enroll"`
	ProvisionDomains     []string                  `json:"provision_domain_suffixes"`
	ProvisionExact       []string                  `json:"provision_exact_domains"`
	DomainChangeSuffixes []string                  `json:"domain_change_suffixes"`
}

type allowlist struct {
	NodeID     string            `json:"node_id"`
	Clients    map[string]access `json:"clients"`
	Enrollment *enrollmentState  `json:"enrollment,omitempty"`
}

type Config struct {
	Project                           func(http.ResponseWriter, *http.Request, ProjectCall) `json:"-"`
	SiteBuild                         SiteBuildTransport                                    `json:"-"`
	SiteEngineArchitecture            string                                                `json:"-"`
	Environment                       EnvironmentBackend                                    `json:"-"`
	Enrollment                        *Enrollment                                           `json:"-"`
	AdditionalClientCA                string                                                `json:"-"`
	EnableDomainPreflight             bool                                                  `json:"enable_domain_change_preflight"`
	CheckDomainChange                 DomainChangeCheck                                     `json:"-"`
	EnableDomainSwitch                bool                                                  `json:"enable_domain_switch"`
	DomainSwitch                      DomainSwitchBackend                                   `json:"-"`
	EnableSiteAlias                   bool                                                  `json:"enable_site_domain_aliases"`
	SiteAlias                         SiteAliasBackend                                      `json:"-"`
	domainSlots                       chan struct{}
	EnableSiteRecyclePreflight        bool                 `json:"enable_site_recycle_preflight"`
	CheckSiteRecycle                  SiteRecyclePreflight `json:"-"`
	EnableSiteLifecycle               bool                 `json:"enable_site_lifecycle"`
	SiteLifecycle                     SiteLifecycleBackend `json:"-"`
	siteRecycleSlots                  chan struct{}
	EnableSiteMySQLTargetHandoff      bool                     `json:"enable_site_mysql_target_handoff"`
	EnableSiteTargetHandoff           bool                     `json:"enable_site_target_handoff_staging"`
	SiteTargetHandoff                 SiteTargetHandoffBackend `json:"-"`
	siteTargetHandoffSlots            chan struct{}
	EnableHandoffDomainPreflight      bool                                  `json:"enable_handoff_domain_preflight"`
	CheckHandoffDomains               TargetHandoffDomainPreflight          `json:"-"`
	EnableHandoffDomainReservation    bool                                  `json:"enable_handoff_domain_reservation"`
	HandoffDomainReservation          TargetHandoffDomainReservationBackend `json:"-"`
	EnableHandoffDomainPreparation    bool                                  `json:"enable_handoff_domain_preparation"`
	HandoffDomainPreparation          TargetHandoffDomainPreparationBackend `json:"-"`
	EnableHandoffDomainCertificate    bool                                  `json:"enable_handoff_domain_certificate"`
	HandoffDomainCertificate          TargetHandoffDomainCertificateBackend `json:"-"`
	handoffDomainSlots                chan struct{}
	EnableSiteSourceDomainSeal        bool                     `json:"enable_site_source_domain_seal"`
	EnableSiteMySQLSourceHandoff      bool                     `json:"enable_site_mysql_source_handoff"`
	EnableSiteSourceHandoff           bool                     `json:"enable_site_source_handoff"`
	SiteSourceHandoff                 SiteSourceHandoffBackend `json:"-"`
	siteSourceHandoffSlots            chan struct{}
	EnableSiteSourceRetirement        bool                                     `json:"enable_site_source_retirement"`
	SiteSourceRetirement              SiteSourceRetirementBackend              `json:"-"`
	EnableSiteDiagnostics             bool                                     `json:"enable_site_diagnostics"`
	ReadSiteOperations                SiteOperationsReader                     `json:"-"`
	EnableDatabaseMigrationCleanup    bool                                     `json:"enable_dedicated_database_migration_cleanup"`
	DatabaseMigrationCleanup          DatabaseMigrationCleanupBackend          `json:"-"`
	DatabaseMigrationCleanupPreflight DatabaseMigrationCleanupPreflightBackend `json:"-"`
	EnableDatabaseMigration           bool                                     `json:"enable_dedicated_database_migration"`
	DatabaseMigration                 DatabaseMigrationBackend                 `json:"-"`
	DatabaseMigrationPreflight        DatabaseMigrationPreflightBackend        `json:"-"`
	EnableDatabasePurge               bool                                     `json:"enable_dedicated_database_purge"`
	DatabasePurge                     DatabasePurgeBackend                     `json:"-"`
	DatabasePurgePreflight            DatabasePurgePreflightBackend            `json:"-"`
	EnableDatabaseRestore             bool                                     `json:"enable_dedicated_database_restore"`
	DatabaseRestore                   DatabaseRestoreBackend                   `json:"-"`
	EnableDatabaseRecycle             bool                                     `json:"enable_dedicated_database_recycle"`
	DatabaseRecyclePreflight          DatabaseRecyclePreflightBackend          `json:"-"`
	DatabaseRecycle                   DatabaseRecycleBackend                   `json:"-"`
	EnableDatabaseBackup              bool                                     `json:"enable_dedicated_database_backup"`
	DatabaseBackup                    DatabaseTaskBackend                      `json:"-"`
	EnableDatabaseRotation            bool                                     `json:"enable_dedicated_database_rotation"`
	DatabaseRotation                  DatabaseTaskBackend                      `json:"-"`
	EnableDatabaseGrants              bool                                     `json:"enable_dedicated_database_grants"`
	DatabaseGrant                     DatabaseTaskBackend                      `json:"-"`
	EnableDatabaseNotes               bool                                     `json:"enable_dedicated_database_notes"`
	DatabaseNote                      DatabaseNoteBackend                      `json:"-"`
	EnableDatabaseRead                bool                                     `json:"enable_dedicated_database_read"`
	ReadDedicatedDatabase             DedicatedDatabaseReader                  `json:"-"`
	databaseReadSlots                 chan struct{}
	EnableCertificateImport           bool                                                        `json:"enable_certificate_import"`
	ImportCertificates                PreparedCertificateBackend                                  `json:"-"`
	UsePanelACME                      bool                                                        `json:"-"`
	EnableAutomaticRenewal            bool                                                        `json:"enable_automatic_certificate_renewal"`
	EnableSitePolicy                  bool                                                        `json:"enable_site_policy"`
	EnableSiteEdit                    bool                                                        `json:"enable_site_edit"`
	SitePolicy                        SitePolicyBackend                                           `json:"-"`
	EnableSiteDetach                  bool                                                        `json:"enable_site_detach"`
	SiteDetach                        SiteDetachBackend                                           `json:"-"`
	IsSiteDetached                    func(context.Context, string, string, string) (bool, error) `json:"-"`
	EnableCertificateRenewal          bool                                                        `json:"enable_certificate_renewal"`
	RenewCertificates                 RenewCertificateBackend                                     `json:"-"`
	EnablePreparedCertificates        bool                                                        `json:"enable_prepared_certificates"`
	ACMEContact                       string                                                      `json:"managed_acme_contact"`
	ACMETermsAccepted                 bool                                                        `json:"managed_acme_terms_accepted"`
	PreparedCertificates              PreparedCertificateBackend                                  `json:"-"`
	// The node operator explicitly enables this in addition to the inbox
	// and candidate verifier.
	EnableActivation      bool                  `json:"enable_managed_activation"`
	IngressAddresses      []netip.Addr          `json:"managed_ingress_addresses"`
	Activation            ActivationBackend     `json:"-"`
	EnableReleaseRetire   bool                  `json:"enable_release_retirement"`
	ReleaseRetire         ReleaseRetireBackend  `json:"-"`
	EnableReleaseReclaim  bool                  `json:"enable_release_reclamation"`
	ReleaseReclaim        ReleaseReclaimBackend `json:"-"`
	managedReadSlots      chan struct{}
	EnableMySQLMessages   bool                                                            `json:"enable_mysql_messages"`
	EnableProvision       bool                                                            `json:"enable_site_provision"`
	EnableCandidate       bool                                                            `json:"enable_static_candidate"`
	CheckCandidate        func(context.Context, CandidateInput) (CandidateReceipt, error) `json:"-"`
	candidateSlots        chan struct{}
	Provision             ProvisionBackend `json:"-"`
	provisionSlots        chan struct{}
	TestIngress           *LocalTestIngress                                           `json:"local_test_ingress"`
	ChangeLocalRelease    func(context.Context, LocalChange) (LocalActivation, error) `json:"-"`
	activationSlots       chan struct{}
	Address               string                                            `json:"listen"`
	CertFile              string                                            `json:"certificate_file"`
	KeyFile               string                                            `json:"key_file"`
	ClientCA              string                                            `json:"client_ca_file"`
	Allowlist             string                                            `json:"allowlist_file"`
	EnableInbox           bool                                              `json:"enable_release_inbox"`
	InboxParent           string                                            `json:"-"`
	AuditRelease          func(action, site, request, principal, ip string) `json:"-"`
	inbox                 *releaseInbox
	CheckPreflight        func(context.Context, PreflightInput) (SitePreflight, error) `json:"-"`
	preflightSlots        chan struct{}
	Describe              func(context.Context, []string) (Node, error)             `json:"-"`
	CheckWebServerRuntime func(context.Context, string, Instance) string            `json:"-"`
	CheckNginxRuntime     func(context.Context, Instance) string                    `json:"-"`
	ReadManagedSite       func(context.Context, string) (*ManagedSite, error)       `json:"-"`
	CheckManagedSite      func(context.Context, string) (*ManagedSiteHealth, error) `json:"-"`
	healthSlots           chan struct{}
}

func Load(path string) (Config, error) {
	var cfg Config
	err := readProtected(path, &cfg)
	return cfg, err
}

type Listener struct {
	*http.Server
	socket net.Listener
	inbox  *releaseInbox
}

func Open(cfg Config) (*Listener, error) {
	if cfg.Describe == nil || cfg.Address == "" {
		return nil, errors.New("SaaS integration address and node provider required")
	}
	if cfg.EnableMySQLMessages && (!cfg.EnableProvision || cfg.Provision == nil) {
		return nil, errors.New("MySQL messages require the managed site provisioning executor")
	}
	if cfg.EnableDatabaseRead != (cfg.ReadDedicatedDatabase != nil) || cfg.EnableDatabaseRead && (!cfg.EnableProvision || cfg.Provision == nil || cfg.ReadManagedSite == nil) {
		return nil, errors.New("SaaS database read requires an explicit setting and machine provisioning")
	}
	if cfg.EnableDatabaseGrants != (cfg.DatabaseGrant != nil) || cfg.EnableDatabaseGrants && !cfg.EnableDatabaseRead {
		return nil, errors.New("SaaS database grants require an explicit setting and database read")
	}
	if cfg.EnableDomainPreflight != (cfg.CheckDomainChange != nil) || cfg.EnableDomainPreflight && !cfg.EnableActivation {
		return nil, errors.New("SaaS domain preflight requires an explicit setting and managed activation")
	}
	if cfg.EnableDomainPreflight {
		cfg.domainSlots = make(chan struct{}, 1)
	}
	if cfg.EnableDomainSwitch != (cfg.DomainSwitch != nil) || cfg.EnableDomainSwitch &&
		(!cfg.EnableDomainPreflight || !cfg.EnableCandidate || cfg.ReadManagedSite == nil || (!cfg.UsePanelACME && (!ValidACMEContact(cfg.ACMEContact) || !cfg.ACMETermsAccepted))) {
		return nil, errors.New("SaaS domain switch requires domain preflight, private candidates and operator ACME configuration")
	}
	if cfg.EnableSiteAlias != (cfg.SiteAlias != nil) || cfg.EnableSiteAlias && !cfg.EnableDomainSwitch {
		return nil, errors.New("SaaS site aliases require explicit configuration and managed domain switching")
	}
	if cfg.EnableSiteDiagnostics != (cfg.ReadSiteOperations != nil) || cfg.EnableSiteDiagnostics && cfg.ReadManagedSite == nil {
		return nil, errors.New("SaaS site diagnostics requires an explicit setting and managed site registration")
	}
	if cfg.EnableDatabaseRotation != (cfg.DatabaseRotation != nil) || cfg.EnableDatabaseRotation && !cfg.EnableDatabaseRead {
		return nil, errors.New("SaaS database rotation requires an explicit setting and database read")
	}
	if cfg.EnableDatabaseBackup != (cfg.DatabaseBackup != nil) || cfg.EnableDatabaseBackup && !cfg.EnableDatabaseRead {
		return nil, errors.New("SaaS database backup requires an explicit setting and database read")
	}
	if cfg.EnableDatabaseRecycle != (cfg.DatabaseRecycle != nil) || cfg.EnableDatabaseRecycle != (cfg.DatabaseRecyclePreflight != nil) ||
		cfg.EnableDatabaseRecycle && (!cfg.EnableDatabaseRead || !cfg.EnableSitePolicy) {
		return nil, errors.New("SaaS database recycle requires an explicit setting, database read and managed site policy")
	}
	if cfg.EnableDatabaseMigrationCleanup != (cfg.DatabaseMigrationCleanup != nil) || cfg.EnableDatabaseMigrationCleanup != (cfg.DatabaseMigrationCleanupPreflight != nil) ||
		cfg.EnableDatabaseMigrationCleanup && (!cfg.EnableDatabaseRead || !cfg.EnableSitePolicy) {
		return nil, errors.New("SaaS database migration cleanup requires an explicit setting, database read and managed site policy")
	}
	if cfg.EnableDatabaseMigration != (cfg.DatabaseMigration != nil) || cfg.EnableDatabaseMigration != (cfg.DatabaseMigrationPreflight != nil) ||
		cfg.EnableDatabaseMigration && (!cfg.EnableDatabaseRead || !cfg.EnableSitePolicy) {
		return nil, errors.New("SaaS database migration requires an explicit setting, database read and managed site policy")
	}
	if cfg.EnableDatabasePurge != (cfg.DatabasePurge != nil) || cfg.EnableDatabasePurge != (cfg.DatabasePurgePreflight != nil) ||
		cfg.EnableDatabasePurge && (!cfg.EnableDatabaseRead || !cfg.EnableSitePolicy) {
		return nil, errors.New("SaaS database purge requires an explicit setting, database read and managed site policy")
	}
	if cfg.EnableDatabaseRestore != (cfg.DatabaseRestore != nil) || cfg.EnableDatabaseRestore && (!cfg.EnableDatabaseRead || !cfg.EnableSitePolicy) {
		return nil, errors.New("SaaS database restore requires an explicit setting, database read and managed site policy")
	}
	if cfg.EnableDatabaseNotes != (cfg.DatabaseNote != nil) || cfg.EnableDatabaseNotes && !cfg.EnableDatabaseRead {
		return nil, errors.New("SaaS database notes require an explicit setting and database read")
	}
	if cfg.EnableDatabaseRead {
		cfg.databaseReadSlots = make(chan struct{}, 2)
	}
	if cfg.EnableSitePolicy != (cfg.SitePolicy != nil) || cfg.EnableSitePolicy && (!cfg.EnableActivation || cfg.ReadManagedSite == nil) {
		return nil, errors.New("SaaS site policy requires an explicit setting and managed activation")
	}
	if cfg.EnableSiteEdit && !cfg.EnableSitePolicy {
		return nil, errors.New("site editing requires the managed site policy executor")
	}
	if cfg.EnableSiteDetach != (cfg.SiteDetach != nil) || cfg.EnableSiteDetach && (!cfg.EnableSitePolicy || cfg.IsSiteDetached == nil) {
		return nil, errors.New("site detach requires managed site policy and a durable admission fence")
	}
	if cfg.EnableSiteRecyclePreflight != (cfg.CheckSiteRecycle != nil) || cfg.EnableSiteRecyclePreflight && !cfg.EnableSitePolicy {
		return nil, errors.New("SaaS site recycle preflight requires an explicit setting and managed site policy")
	}
	if cfg.EnableSiteLifecycle != (cfg.SiteLifecycle != nil) || cfg.EnableSiteLifecycle && !cfg.EnableSiteRecyclePreflight {
		return nil, errors.New("SaaS site lifecycle requires an explicit setting and site recycle preflight")
	}
	if cfg.EnableSiteTargetHandoff != (cfg.SiteTargetHandoff != nil) || cfg.EnableSiteTargetHandoff && (!cfg.EnableProvision || !cfg.EnableActivation || cfg.ReadManagedSite == nil) {
		return nil, errors.New("SaaS target staging requires explicit enablement, machine provisioning and managed activation")
	}
	if cfg.EnableSiteMySQLTargetHandoff && !cfg.EnableSiteTargetHandoff {
		return nil, errors.New("SaaS MySQL target handoff requires target staging")
	}
	if cfg.EnableSiteTargetHandoff {
		cfg.siteTargetHandoffSlots = make(chan struct{}, 1)
	}
	if cfg.EnableHandoffDomainPreflight != (cfg.CheckHandoffDomains != nil) ||
		cfg.EnableHandoffDomainPreflight && (!cfg.EnableSiteTargetHandoff || !cfg.EnableSiteAlias ||
			!cfg.EnablePreparedCertificates || !cfg.EnableInbox || !cfg.EnableCandidate) {
		return nil, errors.New("SaaS handoff domain preflight requires target staging, domain aliases and fresh-site deployment")
	}
	if cfg.EnableHandoffDomainPreflight {
		cfg.handoffDomainSlots = make(chan struct{}, 1)
	}
	if cfg.EnableHandoffDomainReservation != (cfg.HandoffDomainReservation != nil) ||
		cfg.EnableHandoffDomainReservation && !cfg.EnableHandoffDomainPreflight {
		return nil, errors.New("SaaS target domain reservation requires explicit enablement and handoff domain preflight")
	}
	if cfg.EnableHandoffDomainPreparation != (cfg.HandoffDomainPreparation != nil) ||
		cfg.EnableHandoffDomainPreparation && !cfg.EnableHandoffDomainReservation {
		return nil, errors.New("SaaS target domain preparation requires explicit enablement and domain reservation")
	}
	if cfg.EnableHandoffDomainCertificate != (cfg.HandoffDomainCertificate != nil) ||
		cfg.EnableHandoffDomainCertificate && (!cfg.EnableHandoffDomainPreparation || !cfg.EnablePreparedCertificates ||
			(!cfg.UsePanelACME && (!cfg.ACMETermsAccepted || !ValidACMEContact(cfg.ACMEContact)))) {
		return nil, errors.New("SaaS target domain certification requires prepared handoff and node ACME enablement")
	}
	if cfg.EnableSiteSourceHandoff != (cfg.SiteSourceHandoff != nil) || cfg.EnableSiteSourceHandoff && !cfg.EnableSiteLifecycle {
		return nil, errors.New("SaaS source handoff requires an explicit setting and site lifecycle")
	}
	if cfg.EnableSiteSourceDomainSeal {
		if _, ok := cfg.SiteLifecycle.(sourceHandoffDomainBackend); !ok || !cfg.EnableSiteSourceHandoff || !cfg.EnableSiteAlias {
			return nil, errors.New("SaaS source domain seal requires source handoff and domain alias observation")
		}
	}
	if cfg.EnableSiteSourceRetirement != (cfg.SiteSourceRetirement != nil) || cfg.EnableSiteSourceRetirement && (!cfg.EnableSiteSourceHandoff || cfg.ReadManagedSite == nil) {
		return nil, errors.New("SaaS source retirement requires explicit enablement and source handoff")
	}
	if cfg.EnableSiteMySQLSourceHandoff && (!cfg.EnableSiteSourceHandoff || !cfg.EnableSiteSourceRetirement) {
		return nil, errors.New("SaaS MySQL source handoff requires source handoff and retirement")
	}
	if cfg.EnableSiteSourceHandoff {
		cfg.siteSourceHandoffSlots = make(chan struct{}, 1)
	}
	if cfg.EnableSiteRecyclePreflight {
		cfg.siteRecycleSlots = make(chan struct{}, 1)
	}
	if cfg.EnableReleaseReclaim != (cfg.ReleaseReclaim != nil) || cfg.EnableReleaseReclaim && !cfg.EnableReleaseRetire {
		return nil, errors.New("release reclamation requires an explicit setting and retirement")
	}
	if cfg.EnableReleaseRetire != (cfg.ReleaseRetire != nil) || cfg.EnableReleaseRetire && !cfg.EnableActivation {
		return nil, errors.New("release retirement requires an explicit setting and managed activation")
	}
	if cfg.EnableActivation != (cfg.Activation != nil) {
		return nil, errors.New("SaaS managed activation requires an explicit setting and backend")
	}
	if cfg.EnablePreparedCertificates != (cfg.PreparedCertificates != nil) || cfg.EnablePreparedCertificates &&
		(!cfg.EnableProvision || cfg.Provision == nil || cfg.ReadManagedSite == nil || (!cfg.UsePanelACME && (!ValidACMEContact(cfg.ACMEContact) || !cfg.ACMETermsAccepted))) {
		return nil, errors.New("SaaS prepared certificates require provisioning, a backend, ACME contact and terms acceptance")
	}
	if cfg.EnableAutomaticRenewal && !cfg.EnableCertificateRenewal {
		return nil, errors.New("automatic certificate renewal requires managed certificate renewal")
	}
	if cfg.EnableCertificateRenewal != (cfg.RenewCertificates != nil) || cfg.EnableCertificateRenewal &&
		(!cfg.EnableActivation || cfg.ReadManagedSite == nil || (!cfg.UsePanelACME && (!ValidACMEContact(cfg.ACMEContact) || !cfg.ACMETermsAccepted))) {
		return nil, errors.New("SaaS certificate renewal requires managed activation, a backend, ACME contact and terms acceptance")
	}
	if cfg.EnableCertificateImport != (cfg.ImportCertificates != nil) || cfg.EnableCertificateImport &&
		(!cfg.EnableActivation || cfg.ReadManagedSite == nil) {
		return nil, errors.New("SaaS certificate import requires managed activation and an explicit backend")
	}
	if cfg.EnableActivation || cfg.EnablePreparedCertificates {
		if err := ValidateActivationAddresses(cfg.IngressAddresses); err != nil {
			return nil, err
		}
	}
	policy, err := readAllowlist(cfg.Allowlist)
	if err != nil {
		return nil, err
	}
	ca, err := os.ReadFile(cfg.ClientCA)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return nil, errors.New("invalid SaaS integration client CA")
	}
	if cfg.AdditionalClientCA != "" {
		ca, err := os.ReadFile(cfg.AdditionalClientCA)
		if err != nil || !roots.AppendCertsFromPEM(ca) {
			return nil, errors.New("invalid SaaS enrollment client CA")
		}
	}
	cert, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
	if err != nil {
		return nil, err
	}
	socket, err := net.Listen("tcp", cfg.Address)
	if err != nil {
		return nil, err
	}
	if cfg.EnableInbox {
		if cfg.InboxParent == "" {
			socket.Close()
			return nil, errors.New("SaaS release inbox parent required")
		}
		cfg.inbox, err = openReleaseInbox(cfg.InboxParent)
		if err != nil {
			socket.Close()
			return nil, err
		}
	}
	if cfg.inbox != nil && cfg.CheckPreflight != nil {
		cfg.preflightSlots = make(chan struct{}, 1)
	}
	if cfg.EnableProvision {
		if cfg.Provision == nil {
			socket.Close()
			if cfg.inbox != nil {
				cfg.inbox.close()
			}
			return nil, errors.New("SaaS provision backend required")
		}
		cfg.provisionSlots = make(chan struct{}, 1)
	}
	if cfg.EnableCandidate {
		if cfg.inbox == nil || cfg.CheckCandidate == nil {
			socket.Close()
			if cfg.inbox != nil {
				cfg.inbox.close()
			}
			return nil, errors.New("SaaS static candidate requires release inbox and backend")
		}
		cfg.candidateSlots = make(chan struct{}, 1)
	}
	if cfg.Activation != nil && (cfg.candidateSlots == nil || cfg.ReadManagedSite == nil) {
		socket.Close()
		if cfg.inbox != nil {
			cfg.inbox.close()
		}
		return nil, errors.New("SaaS activation requires managed site registration and candidate validation")
	}
	if cfg.Activation != nil {
		cfg.managedReadSlots = make(chan struct{}, 4)
	}
	if cfg.CheckManagedSite != nil {
		cfg.healthSlots = make(chan struct{}, 1)
	}
	if cfg.TestIngress != nil {
		if cfg.inbox == nil || cfg.ChangeLocalRelease == nil || !idPattern.MatchString(cfg.TestIngress.Nginx) ||
			cfg.TestIngress.Port < 1024 || cfg.TestIngress.Port > 65535 {
			socket.Close()
			if cfg.inbox != nil {
				cfg.inbox.close()
			}
			return nil, errors.New("invalid local test release ingress")
		}
		cfg.activationSlots = make(chan struct{}, 1)
	}
	server := &http.Server{
		Handler: handler(cfg, policy.NodeID), MaxHeaderBytes: 16 << 10,
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 45 * time.Second, IdleTimeout: 20 * time.Second,
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert,
			ClientCAs: roots, Certificates: []tls.Certificate{cert},
		},
	}
	if cfg.Enrollment != nil {
		cfg.Enrollment.configure(server)
	}
	return &Listener{Server: server, socket: socket, inbox: cfg.inbox}, nil
}

func (s *Listener) Addr() net.Addr { return s.socket.Addr() }

func (s *Listener) Shutdown(ctx context.Context) error {
	defer s.socket.Close()
	err := s.Server.Shutdown(ctx)
	if err != nil {
		_ = s.Server.Close()
	}
	if s.inbox != nil {
		s.inbox.close()
	}
	return err
}

func (s *Listener) Run() error {
	return s.ServeTLS(s.socket, "", "")
}

func readAllowlist(path string) (allowlist, error) {
	var policy allowlist
	if err := readProtectedLimit(path, &policy, 1<<20); err != nil {
		return policy, err
	}
	return validateAllowlist(policy)
}

func validateAllowlist(policy allowlist) (allowlist, error) {
	if !idPattern.MatchString(policy.NodeID) || len(policy.Clients) > 256 {
		return policy, errors.New("invalid SaaS integration node or allowlist")
	}
	type owner struct{ principal, site, resource string }
	bySite, byResource := map[string]owner{}, map[string]owner{}
	provisionOwners := map[string]string{}
	knownScopes := []string{"node.read", "release.read", "release.write", "release.cancel", "release.preflight", "release.test_activate", candidateScope, activationScope, ReleaseRetireScope, ReleaseReclaimScope,
		"metrics.read", "site.read", "site.health", "site.provision", ProvisionAbandonScope, SiteDiagnosticsScope, DomainPreflightScope, DomainSwitchScope, SiteRecyclePreflightScope, SiteRecycleScope, SiteRestoreScope, SiteSourceHandoffScope, SiteSourceHandoffDomainsScope, SiteSourceRetirementScope, SiteSourceDomainRetirementScope, SiteMySQLSourceHandoffScope, SiteTargetHandoffScope, TargetHandoffDomainReservationScope, TargetHandoffDomainPreparationScope, TargetHandoffDomainCertificateScope, TargetHandoffDomainIngressScope, TargetHandoffDomainPayloadScope, TargetHandoffDomainReleaseScope, TargetHandoffDomainRuntimeScope, TargetHandoffDomainAdoptionScope, MySQLHandoffPrepareScope, preparedCertificateScope, RenewCertificateScope, ImportCertificateScope, DedicatedDatabaseReadScope,
		DatabaseNoteScope, DatabaseGrantScope, DatabaseRotationScope, DatabaseBackupScope, DatabaseRecycleScope, DatabaseRestoreScope, DatabasePurgeScope,
		DatabaseMigrationScope, DatabaseMigrationCleanupScope, SitePolicyReadScope, SitePolicyWriteScope, SiteEditScope, SiteDetachScope, MySQLMessagesCapability, SiteAliasScope}
	for fingerprint, a := range policy.Clients {
		if !certPattern.MatchString(fingerprint) || !idPattern.MatchString(a.Principal) || len(a.MySQL) > 64 || len(a.MySQLHandoffSources) > 64 || len(a.Scopes) == 0 ||
			len(a.Scopes) > len(knownScopes) || len(a.ReleaseSites) > 512 || len(a.ManagedSites) > 128 || len(a.ProvisionSites) > 128 ||
			len(a.ProvisionDomains)+len(a.ProvisionExact) > 32 || len(a.DomainChangeSuffixes) > 32 {
			return policy, errors.New("invalid SaaS integration principal or scope")
		}
		if a.Binding != "" || a.AutomaticDomains {
			if policy.Enrollment == nil {
				return policy, errors.New("missing SaaS connection binding")
			}
			connection, ok := policy.Enrollment.Connections[a.Binding]
			if !ok || !idPattern.MatchString(a.Binding) || connection.Principal != a.Principal ||
				!certPattern.MatchString(connection.Fingerprint) || connection.Revoked ||
				(a.AutomaticDomains && connection.AdoptPrincipal != "") {
				return policy, errors.New("invalid SaaS connection binding")
			}
		}
		scopes := map[string]bool{}
		for _, scope := range a.Scopes {
			if scopes[scope] || !slices.Contains(knownScopes, scope) {
				return policy, errors.New("invalid or duplicate SaaS integration scope")
			}
			scopes[scope] = true
		}
		releaseIO := scopes["release.read"] || scopes["release.write"] || scopes["release.cancel"]
		fixedRelease := scopes["release.preflight"] || scopes["release.test_activate"]
		if (fixedRelease && len(a.ReleaseSites) == 0) || (len(a.ReleaseSites) > 0 && !fixedRelease && !releaseIO) ||
			(releaseIO && len(a.ReleaseSites) == 0 && !a.ReleaseOwnedSites) || (a.ReleaseOwnedSites && (!releaseIO || !scopes["site.provision"])) {
			return policy, errors.New("release scope requires authorized sites")
		}

		for _, id := range a.ReleaseSites {
			if !idPattern.MatchString(id) {
				return policy, errors.New("invalid SaaS release site grant")
			}
		}
		for _, id := range a.MySQL {
			if !idPattern.MatchString(id) {
				return policy, errors.New("invalid SaaS integration database identity")
			}
		}
		managedScope := scopes["site.read"] || scopes["site.health"] || scopes[SiteDiagnosticsScope] || scopes[DomainPreflightScope] || scopes[SiteRecyclePreflightScope] || scopes[SiteRecycleScope] || scopes[SiteRestoreScope] || scopes[SiteSourceHandoffScope] || scopes[SiteTargetHandoffScope] || scopes[RenewCertificateScope] || scopes[ImportCertificateScope] || scopes[SitePolicyReadScope] || scopes[SitePolicyWriteScope] || scopes[SiteEditScope] || scopes[SiteDetachScope] || scopes[candidateScope] || scopes[activationScope] || scopes[ReleaseRetireScope] || scopes[ReleaseReclaimScope]
		if (len(a.ManagedSites) != 0 && !managedScope) ||
			(managedScope && len(a.ManagedSites) == 0 && len(a.ProvisionSites) == 0 && !a.ProvisionAutoEnroll) {
			return policy, errors.New("site scope requires explicit managed site bindings")
		}
		if scopes["site.provision"] != (len(a.ProvisionSites) != 0 || a.ProvisionAutoEnroll) || scopes["site.provision"] != (len(a.ProvisionDomains)+len(a.ProvisionExact) != 0 || a.AutomaticDomains) {
			return policy, errors.New("site provisioning requires explicit site and domain grants")
		}
		if scopes[SiteSourceHandoffDomainsScope] && (!scopes[SiteSourceHandoffScope] || !scopes[SiteRecycleScope] ||
			!scopes[SiteAliasScope] || !scopes[DomainPreflightScope]) {
			return policy, errors.New("source domain seal scope requires complete recycle, source and domain scopes")
		}
		if scopes[SiteSourceDomainRetirementScope] && (!scopes[SiteSourceHandoffDomainsScope] || !scopes[SiteSourceRetirementScope]) {
			return policy, errors.New("source domain retirement requires domain seal and source retirement scopes")
		}
		if scopes[SiteSourceRetirementScope] && !scopes[SiteSourceHandoffScope] {
			return policy, errors.New("source retirement requires source handoff permission")
		}
		if scopes[SiteMySQLSourceHandoffScope] != (len(a.MySQLHandoffSources) != 0) ||
			scopes[SiteMySQLSourceHandoffScope] && (!scopes[SiteSourceHandoffScope] || !scopes[SiteSourceRetirementScope]) {
			return policy, errors.New("MySQL source handoff requires separate source, retirement and instance grants")
		}
		sourceGrants := map[MySQLHandoffSourceGrant]bool{}
		for _, grant := range a.MySQLHandoffSources {
			if !grant.valid(policy.NodeID) || !slices.Contains(a.MySQL, grant.SourceInstance) || sourceGrants[grant] {
				return policy, errors.New("invalid or duplicate SaaS MySQL source handoff grant")
			}
			sourceGrants[grant] = true
		}
		if scopes[SiteTargetHandoffScope] && !scopes["site.provision"] {
			return policy, errors.New("target staging requires machine provisioning ownership")
		}
		if scopes[TargetHandoffDomainReservationScope] && (!scopes[SiteTargetHandoffScope] || !scopes[SiteAliasScope] || !scopes[DomainPreflightScope]) {
			return policy, errors.New("target domain reservation requires staging, alias and domain preflight scopes")
		}
		if scopes[TargetHandoffDomainPreparationScope] && !scopes[TargetHandoffDomainReservationScope] {
			return policy, errors.New("target domain preparation requires domain reservation scope")
		}
		if scopes[TargetHandoffDomainPayloadScope] && !scopes[TargetHandoffDomainIngressScope] {
			return policy, errors.New("target domain payload requires stopped HTTPS installation scope")
		}
		if scopes[TargetHandoffDomainReleaseScope] && (!scopes[TargetHandoffDomainPayloadScope] ||
			!scopes["release.read"] || !scopes["release.write"] || !scopes[candidateScope]) {
			return policy, errors.New("target domain release requires staging, release read/write and candidate scopes")
		}
		if scopes[TargetHandoffDomainAdoptionScope] && !scopes[TargetHandoffDomainRuntimeScope] {
			return policy, errors.New("target domain adoption requires stopped runtime restore scope")
		}
		if scopes[TargetHandoffDomainRuntimeScope] && !scopes[TargetHandoffDomainReleaseScope] {
			return policy, errors.New("target domain runtime requires group release scope")
		}
		if scopes[TargetHandoffDomainIngressScope] && !scopes[TargetHandoffDomainCertificateScope] {
			return policy, errors.New("target domain HTTPS installation requires domain certification scope")
		}
		if scopes[TargetHandoffDomainCertificateScope] && !scopes[TargetHandoffDomainPreparationScope] {
			return policy, errors.New("target domain certification requires domain preparation scope")
		}
		if scopes[MySQLHandoffPrepareScope] && (!scopes[SiteTargetHandoffScope] || !scopes[activationScope] || len(a.MySQL) == 0) {
			return policy, errors.New("MySQL target handoff requires staging, activation and approved MySQL instances")
		}
		if scopes[ProvisionAbandonScope] && !scopes["site.provision"] {
			return policy, errors.New("abandoning a provisional request requires site provisioning ownership")
		}
		if scopes[MySQLMessagesCapability] && (!scopes["site.provision"] || len(a.MySQL) == 0) {
			return policy, errors.New("MySQL message storage requires site provisioning and approved instances")
		}
		if scopes[DedicatedDatabaseReadScope] && (!scopes["site.provision"] || len(a.MySQL) == 0) {
			return policy, errors.New("database scope requires machine provisioning and explicit MySQL instances")
		}
		if (scopes[DatabaseNoteScope] || scopes[DatabaseGrantScope] || scopes[DatabaseRotationScope] || scopes[DatabaseBackupScope] || scopes[DatabaseRecycleScope] || scopes[DatabaseRestoreScope] || scopes[DatabasePurgeScope] || scopes[DatabaseMigrationScope] || scopes[DatabaseMigrationCleanupScope]) && !scopes[DedicatedDatabaseReadScope] {
			return policy, errors.New("database write scope requires dedicated database read")
		}
		if scopes[preparedCertificateScope] && !scopes["site.provision"] {
			return policy, errors.New("certificate issuance requires site provisioning ownership")
		}
		for _, site := range a.ProvisionSites {
			if !idPattern.MatchString(site) || (provisionOwners[site] != "" && provisionOwners[site] != a.Principal) {
				return policy, errors.New("invalid or conflicting provision site grant")
			}
			provisionOwners[site] = a.Principal
		}
		for _, suffix := range a.ProvisionDomains {
			if !validPreflightDomain(suffix) || suffix == "localhost.localdomain" {
				return policy, errors.New("invalid provision domain suffix")
			}
		}
		for _, host := range a.ProvisionExact {
			if !validPreflightDomain(host) || host == "localhost.localdomain" {
				return policy, errors.New("invalid exact provision domain")
			}
		}
		if !a.AutomaticDomains && scopes[DomainPreflightScope] != (len(a.DomainChangeSuffixes) > 0) {
			return policy, errors.New("domain preflight requires explicit domain suffix grants")
		}
		if (scopes[DomainSwitchScope] || scopes[SiteAliasScope]) && !scopes[DomainPreflightScope] {
			return policy, errors.New("domain switch requires the domain preflight grant")
		}
		for _, suffix := range a.DomainChangeSuffixes {
			if !validPreflightDomain(suffix) || suffix == "localhost.localdomain" {
				return policy, errors.New("invalid domain change suffix")
			}
		}
		for site, resource := range a.ManagedSites {
			ref := owner{a.Principal, site, resource}
			if !idPattern.MatchString(site) || !idPattern.MatchString(resource) {
				return policy, errors.New("invalid managed site binding")
			}
			if prev, ok := bySite[site]; ok && prev != ref {
				return policy, errors.New("conflicting managed SaaS site binding")
			}
			if prev, ok := byResource[resource]; ok && prev != ref {
				return policy, errors.New("conflicting managed OpsView site binding")
			}
			bySite[site], byResource[resource] = ref, ref
		}
	}
	for site := range provisionOwners {
		if _, exists := bySite[site]; exists {
			return policy, errors.New("provision grant conflicts with manual enrollment")
		}
	}
	return policy, nil
}

func readProtected(path string, target any) error {
	return readProtectedLimit(path, target, 64<<10)
}

func readProtectedLimit(path string, target any, maxPolicy int64) error {
	before, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !before.Mode().IsRegular() || before.Mode().Perm()&0022 != 0 || before.Size() > maxPolicy {
		return errors.New("SaaS integration settings must be a protected regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	actual, err := f.Stat()
	if err != nil || !os.SameFile(before, actual) {
		return errors.New("SaaS integration settings changed while reading")
	}
	d := json.NewDecoder(io.LimitReader(f, maxPolicy+1))
	d.DisallowUnknownFields()
	if err := d.Decode(target); err != nil || d.Decode(new(any)) != io.EOF {
		return errors.New("invalid SaaS integration settings")
	}
	return nil
}

func handler(cfg Config, nodeID string) http.Handler {
	nodeHealthSlots := make(chan struct{}, 1)
	auth := func(next func(http.ResponseWriter, *http.Request, access)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				methodFailure(w, http.MethodGet)
				return
			}
			client, err := machineAccess(cfg, nodeID, r)
			if err != nil {
				writeReleaseError(w, err)
				return
			}
			if !slices.Contains(client.Scopes, "node.read") {
				writeReleaseError(w, errRevoked)
				return
			}
			next(w, r, client)
		}
	}
	mux := http.NewServeMux()
	if cfg.Environment != nil {
		for _, route := range []string{"GET " + prefix + "environment", "GET " + prefix + "environment/{request}", "PUT " + prefix + "environment/{request}"} {
			mux.HandleFunc(route, func(w http.ResponseWriter, r *http.Request) { serveEnvironment(cfg, nodeID, w, r) })
		}
	}
	mux.HandleFunc(prefix+"node", auth(func(w http.ResponseWriter, r *http.Request, client access) {
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		report, err := cfg.Describe(ctx, client.MySQL)
		if err != nil {
			failure(w, http.StatusServiceUnavailable, "NODE_UNAVAILABLE")
			return
		}
		report.ID = nodeID
		report.APIVersion = 1
		// Capabilities are derived from mounted handlers, not panel inventory.
		report.Capabilities = []string{"node.read"}
		report.PairingBinding = client.Binding
		if cfg.Environment != nil && client.Binding != "" {
			report.Capabilities = append(report.Capabilities, EnvironmentCapability)
			report.EnvironmentRequired = client.ProvisionAutoEnroll
		}
		if cfg.provisionSlots != nil && slices.Contains(client.Scopes, "site.provision") {
			report.Capabilities = append(report.Capabilities, "site.provision")
			if slices.Contains(client.Scopes, ProvisionAbandonScope) {
				report.Capabilities = append(report.Capabilities, ProvisionAbandonScope)
			}
			if cfg.EnableMySQLMessages && slices.Contains(client.Scopes, MySQLMessagesCapability) {
				report.Capabilities = append(report.Capabilities, MySQLMessagesCapability)
			}
		}
		if deploymentPreflightAllowed(cfg, client) {
			report.Capabilities = append(report.Capabilities, "site.deployment_preflight")
		}
		if cfg.PreparedCertificates != nil && slices.Contains(client.Scopes, preparedCertificateScope) {
			report.Capabilities = append(report.Capabilities, preparedCertificateScope)
		}
		if cfg.RenewCertificates != nil && slices.Contains(client.Scopes, RenewCertificateScope) &&
			(len(client.ManagedSites) != 0 || cfg.provisionSlots != nil && (client.ProvisionAutoEnroll || len(client.ProvisionSites) != 0)) {
			report.Capabilities = append(report.Capabilities, RenewCertificateScope)
		}
		if cfg.ImportCertificates != nil && slices.Contains(client.Scopes, ImportCertificateScope) &&
			(len(client.ManagedSites) != 0 || cfg.provisionSlots != nil && (client.ProvisionAutoEnroll || len(client.ProvisionSites) != 0)) {
			report.Capabilities = append(report.Capabilities, ImportCertificateScope)
		}
		if cfg.ReadDedicatedDatabase != nil && slices.Contains(client.Scopes, DedicatedDatabaseReadScope) && len(client.MySQL) > 0 {
			report.Capabilities = append(report.Capabilities, DedicatedDatabaseReadScope)
		}
		if cfg.DatabaseGrant != nil && slices.Contains(client.Scopes, DatabaseGrantScope) {
			report.Capabilities = append(report.Capabilities, DatabaseGrantScope)
		}
		if cfg.DatabaseRotation != nil && slices.Contains(client.Scopes, DatabaseRotationScope) {
			report.Capabilities = append(report.Capabilities, DatabaseRotationScope)
		}
		if cfg.DatabaseBackup != nil && slices.Contains(client.Scopes, DatabaseBackupScope) {
			report.Capabilities = append(report.Capabilities, DatabaseBackupScope)
		}
		if cfg.DatabaseRecycle != nil && slices.Contains(client.Scopes, DatabaseRecycleScope) {
			report.Capabilities = append(report.Capabilities, DatabaseRecycleScope)
		}
		if cfg.DatabaseMigrationCleanup != nil && slices.Contains(client.Scopes, DatabaseMigrationCleanupScope) {
			report.Capabilities = append(report.Capabilities, DatabaseMigrationCleanupScope)
		}
		if cfg.DatabaseMigration != nil && slices.Contains(client.Scopes, DatabaseMigrationScope) {
			report.Capabilities = append(report.Capabilities, DatabaseMigrationScope)
		}
		if cfg.DatabasePurge != nil && slices.Contains(client.Scopes, DatabasePurgeScope) {
			report.Capabilities = append(report.Capabilities, DatabasePurgeScope)
		}
		if cfg.DatabaseRestore != nil && slices.Contains(client.Scopes, DatabaseRestoreScope) {
			report.Capabilities = append(report.Capabilities, DatabaseRestoreScope)
		}
		if cfg.DatabaseNote != nil && slices.Contains(client.Scopes, DatabaseNoteScope) {
			report.Capabilities = append(report.Capabilities, DatabaseNoteScope)
		}
		if cfg.Project != nil && slices.Contains(client.Scopes, "metrics.read") {
			report.Capabilities = append(report.Capabilities, "metrics.read")
		}
		if cfg.ReadManagedSite != nil && slices.Contains(client.Scopes, "site.read") {
			report.Capabilities = append(report.Capabilities, "site.read")
		}
		if cfg.CheckManagedSite != nil && slices.Contains(client.Scopes, "site.health") {
			report.Capabilities = append(report.Capabilities, "site.health")
		}
		if cfg.ReadSiteOperations != nil && slices.Contains(client.Scopes, SiteDiagnosticsScope) &&
			(len(client.ManagedSites) != 0 || cfg.provisionSlots != nil && (client.ProvisionAutoEnroll || len(client.ProvisionSites) != 0)) {
			report.Capabilities = append(report.Capabilities, SiteDiagnosticsScope)
		}
		if cfg.siteRecycleSlots != nil && slices.Contains(client.Scopes, SiteRecyclePreflightScope) &&
			(len(client.ManagedSites) != 0 || cfg.provisionSlots != nil && (client.ProvisionAutoEnroll || len(client.ProvisionSites) != 0)) {
			report.Capabilities = append(report.Capabilities, SiteRecyclePreflightScope)
		}
		if cfg.SiteTargetHandoff != nil && slices.Contains(client.Scopes, SiteTargetHandoffScope) && (client.ProvisionAutoEnroll || len(client.ProvisionSites) != 0) {
			report.Capabilities = append(report.Capabilities, SiteTargetHandoffScope)
			if slices.Contains(client.Scopes, activationScope) {
				report.Capabilities = append(report.Capabilities, TargetHandoffDisabledCapability)
				if cfg.SitePolicy != nil && slices.Contains(client.Scopes, "site.policy.read") && slices.Contains(client.Scopes, "site.policy.write") {
					report.Capabilities = append(report.Capabilities, TargetHandoffAccessCapability)
				}
			}
		}
		if targetHandoffDomainPreflightAllowed(cfg, client) {
			report.Capabilities = append(report.Capabilities, TargetHandoffDomainPreflightCapability, TargetHandoffDomainDeadlineCapability)
		}
		if targetHandoffDomainReservationAllowed(cfg, client) {
			report.Capabilities = append(report.Capabilities, TargetHandoffDomainReservationScope)
		}
		if targetHandoffDomainPreparationAllowed(cfg, client) {
			report.Capabilities = append(report.Capabilities, TargetHandoffDomainPreparationScope)
		}
		if targetHandoffDomainPayloadAllowed(cfg, client) {
			report.Capabilities = append(report.Capabilities, TargetHandoffDomainPayloadScope)
		}
		if targetDomainAdoptionAllowed(cfg, client) {
			report.Capabilities = append(report.Capabilities, TargetHandoffDomainAdoptionScope)
		}
		if targetDomainRuntimeAllowed(cfg, client) {
			report.Capabilities = append(report.Capabilities, TargetHandoffDomainRuntimeScope)
		}
		if targetDomainReleaseAllowed(cfg, client) {
			report.Capabilities = append(report.Capabilities, TargetHandoffDomainReleaseScope)
		}
		if targetHandoffDomainIngressAllowed(cfg, client) {
			report.Capabilities = append(report.Capabilities, TargetHandoffDomainIngressScope)
		}
		if targetHandoffDomainCertificateAllowed(cfg, client) {
			report.Capabilities = append(report.Capabilities, TargetHandoffDomainCertificateScope)
		}
		if cfg.EnableSiteMySQLTargetHandoff && slices.Contains(report.Capabilities, TargetHandoffAccessCapability) &&
			slices.Contains(client.Scopes, MySQLHandoffPrepareScope) && deploymentPreflightAllowed(cfg, client) &&
			slices.ContainsFunc(report.MySQL, func(i Instance) bool { return slices.Contains(client.MySQL, i.ID) }) {
			report.Capabilities = append(report.Capabilities, MySQLHandoffPrepareScope)
		}

		if cfg.SiteLifecycle != nil && (len(client.ManagedSites) != 0 || cfg.provisionSlots != nil && (client.ProvisionAutoEnroll || len(client.ProvisionSites) != 0)) {
			scopes := []string{SiteRecycleScope, SiteRestoreScope}
			if cfg.SiteSourceHandoff != nil {
				scopes = append(scopes, SiteSourceHandoffScope)
				if sourceHandoffDomainSealAllowed(cfg, client) {
					scopes = append(scopes, SiteSourceHandoffDomainsScope)
				}
				if sourceHandoffDomainsAllowed(cfg, client) {
					scopes = append(scopes, SourceHandoffDomainsCapability)
				}
			}
			if sourceDomainRetirementAllowed(cfg, client) {
				scopes = append(scopes, SiteSourceDomainRetirementScope)
			}
			if cfg.SiteSourceRetirement != nil && slices.Contains(client.Scopes, SiteSourceHandoffScope) {
				scopes = append(scopes, SiteSourceRetirementScope)
			}
			if cfg.EnableSiteMySQLSourceHandoff && cfg.SiteSourceRetirement != nil &&
				slices.Contains(client.Scopes, SiteSourceHandoffScope) && slices.Contains(client.Scopes, SiteSourceRetirementScope) &&
				slices.Contains(report.Capabilities, DedicatedDatabaseReadScope) &&
				slices.ContainsFunc(client.MySQLHandoffSources, func(g MySQLHandoffSourceGrant) bool { return slices.Contains(client.MySQL, g.SourceInstance) }) {
				scopes = append(scopes, SiteMySQLSourceHandoffScope)
			}
			for _, scope := range scopes {
				if scope == SourceHandoffDomainsCapability || slices.Contains(client.Scopes, scope) {
					report.Capabilities = append(report.Capabilities, scope)
				}
			}
		}
		if cfg.domainSlots != nil && slices.Contains(client.Scopes, DomainPreflightScope) &&
			(len(client.ManagedSites) != 0 || cfg.provisionSlots != nil && (client.ProvisionAutoEnroll || len(client.ProvisionSites) != 0)) {
			report.Capabilities = append(report.Capabilities, DomainPreflightScope)
			if cfg.DomainSwitch != nil && slices.Contains(client.Scopes, DomainSwitchScope) {
				report.Capabilities = append(report.Capabilities, DomainSwitchScope)
			}
			if cfg.SiteAlias != nil && slices.Contains(client.Scopes, SiteAliasScope) {
				report.Capabilities = append(report.Capabilities, SiteAliasScope)
			}
		}
		if cfg.ReleaseReclaim != nil && slices.Contains(client.Scopes, ReleaseReclaimScope) &&
			(len(client.ManagedSites) != 0 || cfg.provisionSlots != nil && (client.ProvisionAutoEnroll || len(client.ProvisionSites) != 0)) {
			report.Capabilities = append(report.Capabilities, ReleaseReclaimScope)
		}
		if cfg.ReleaseRetire != nil && slices.Contains(client.Scopes, ReleaseRetireScope) &&
			(len(client.ManagedSites) != 0 || cfg.provisionSlots != nil && (client.ProvisionAutoEnroll || len(client.ProvisionSites) != 0)) {
			report.Capabilities = append(report.Capabilities, ReleaseRetireScope)
		}
		if cfg.inbox != nil {
			for _, capability := range []string{"release.read", "release.write", "release.cancel"} {
				if slices.Contains(client.Scopes, capability) && (len(client.ReleaseSites) > 0 || cfg.provisionSlots != nil && client.ReleaseOwnedSites) {
					report.Capabilities = append(report.Capabilities, capability)
				}
			}
		}
		if cfg.inbox != nil && slices.Contains(report.Capabilities, "release.read") && slices.Contains(report.Capabilities, "release.write") {
			report.Capabilities = append(report.Capabilities, "release.publish_faults")
		}
		if cfg.inbox != nil && cfg.candidateSlots != nil && slices.Contains(report.Capabilities, "release.write") && slices.Contains(client.Scopes, candidateScope) {
			report.Capabilities = append(report.Capabilities, "release.cdn_assets", "release.cdn_versions", "release.form_captcha_optional")
			if _, ok := cfg.Activation.(releaseDeltaBackend); ok && runtime.GOOS == "linux" {
				report.Capabilities = append(report.Capabilities, releaseDeltaCapability)
			}
			if cfg.Activation != nil && slices.Contains(client.Scopes, activationScope) &&
				(cfg.SiteEngineArchitecture == "amd64" || cfg.SiteEngineArchitecture == "arm64") {
				report.Capabilities = append(report.Capabilities, "release.site_runtime_v1", "release.site_directory_v1", "release.site_runtime_arch."+cfg.SiteEngineArchitecture)
				if cfg.SiteBuild != nil {
					report.Capabilities = append(report.Capabilities, "release.site_static_build_v1")
				}
			}
		}
		if cfg.preflightSlots != nil && slices.Contains(client.Scopes, "release.preflight") {
			report.Capabilities = append(report.Capabilities, "release.preflight")
		}
		if cfg.activationSlots != nil && slices.Contains(client.Scopes, "release.test_activate") {
			report.Capabilities = append(report.Capabilities, "release.test_activate")
		}
		if cfg.candidateSlots != nil && slices.Contains(client.Scopes, candidateScope) && (len(client.ManagedSites) != 0 || cfg.provisionSlots != nil) {
			report.Capabilities = append(report.Capabilities, candidateScope)
		}
		if cfg.SitePolicy != nil && (len(client.ManagedSites) != 0 || cfg.provisionSlots != nil && (client.ProvisionAutoEnroll || len(client.ProvisionSites) != 0)) {
			for _, scope := range []string{SitePolicyReadScope, SitePolicyWriteScope} {
				if slices.Contains(client.Scopes, scope) {
					report.Capabilities = append(report.Capabilities, scope)
				}
			}
			if cfg.EnableSiteEdit && slices.Contains(client.Scopes, SiteEditScope) {
				report.Capabilities = append(report.Capabilities, SiteEditScope)
			}
			if cfg.EnableSiteDetach && slices.Contains(client.Scopes, SiteDetachScope) {
				report.Capabilities = append(report.Capabilities, SiteDetachScope)
			}
		}
		if cfg.Activation != nil && slices.Contains(client.Scopes, activationScope) &&
			(len(client.ManagedSites) != 0 || cfg.provisionSlots != nil && (client.ProvisionAutoEnroll || len(client.ProvisionSites) != 0)) {
			report.Capabilities = append(report.Capabilities, activationScope)
		}
		if report.MySQL == nil {
			report.MySQL = []Instance{}
		}
		if slices.Equal(r.Header.Values("SaaS-Include-Node-Health"), []string{"1"}) {
			checkWeb := report.WebServerID != "" && cfg.CheckWebServerRuntime != nil ||
				report.Nginx != nil && cfg.CheckNginxRuntime != nil
			checkCertificates := cfg.ReadManagedSite != nil && slices.Contains(client.Scopes, "site.read")
			if checkWeb || checkCertificates {
				addNodeHealth(ctx, cfg, nodeID, client, &report, nodeHealthSlots, checkWeb, checkCertificates)
				latest, err := machineAccess(cfg, nodeID, r)
				if err != nil || !managedAdmissionEqual(client, latest) || !slices.Equal(latest.Scopes, client.Scopes) || !slices.Equal(latest.MySQL, client.MySQL) {
					writeReleaseError(w, errRevoked)
					return
				}
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(report)
	}))
	mux.HandleFunc(prefix+"openapi.json", auth(func(w http.ResponseWriter, _ *http.Request, _ access) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(spec)
	}))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 || r.Header.Get("Origin") != "" {
			failure(w, http.StatusForbidden, "PRINCIPAL_DENIED")
			return
		}
		canonical := r.URL.EscapedPath()
		if metric, ok := strings.CutPrefix(canonical, prefix+"metrics/"); ok && cfg.Project != nil {
			switch metric {
			case "capabilities", "system", "projects", "sites":
				serveProject(cfg, nodeID, w, r, "metrics-"+metric)
			default:
				http.NotFound(w, r)
			}
			return
		}
		if action, ok := strings.CutPrefix(canonical, prefix+"projects/"); ok && cfg.Project != nil && !strings.HasPrefix(action, "metrics-") {
			serveProject(cfg, nodeID, w, r, action)
			return
		}
		if cfg.Environment != nil {
			request, requestPath := strings.CutPrefix(canonical, prefix+"environment/")
			if canonical == prefix+"environment" || requestPath && idPattern.MatchString(request) {
				mux.ServeHTTP(w, r)
				return
			}
		}
		if cfg.SiteDetach != nil {
			if match := siteDetachPath.FindStringSubmatch(canonical); match != nil {
				serveSiteDetach(cfg, nodeID, w, r, match[1], match[2], match[3] == "/preflight")
				return
			}
		}
		if cfg.IsSiteDetached != nil {
			tail := strings.TrimPrefix(canonical, prefix+"sites/")
			site, _, _ := strings.Cut(tail, "/")
			if idPattern.MatchString(site) {
				if _, err := machineAccess(cfg, nodeID, r); err != nil {
					writeReleaseError(w, err)
					return
				}
				if !requireReleaseNode(nodeID, w, r) {
					return
				}
				ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
				detached, err := cfg.IsSiteDetached(ctx, nodeID, site, "")
				cancel()
				if err != nil {
					writeActivationError(w, err)
					return
				}
				if detached {
					failure(w, http.StatusNotFound, "SITE_NOT_FOUND")
					return
				}
			}
		}
		if cfg.ReadDedicatedDatabase != nil {
			if match := dedicatedDatabasePath.FindStringSubmatch(canonical); match != nil {
				serveDedicatedDatabase(cfg, nodeID, w, r, match[1], "", "", DedicatedDatabaseReadScope, match[2] != "")
				return
			}
		}
		if cfg.DatabaseGrant != nil {
			if match := databaseGrantPath.FindStringSubmatch(canonical); match != nil {
				serveDedicatedDatabase(cfg, nodeID, w, r, match[1], match[2], strings.TrimPrefix(match[3], "/"), DatabaseGrantScope, false)
				return
			}
		}
		if cfg.DatabaseRotation != nil {
			if match := databaseRotationPath.FindStringSubmatch(canonical); match != nil {
				serveDedicatedDatabase(cfg, nodeID, w, r, match[1], match[2], strings.TrimPrefix(match[3], "/"), DatabaseRotationScope, false)
				return
			}
		}
		if cfg.DatabaseBackup != nil {
			if match := databaseBackupPath.FindStringSubmatch(canonical); match != nil {
				serveDedicatedDatabase(cfg, nodeID, w, r, match[1], match[2], strings.TrimPrefix(match[3], "/"), DatabaseBackupScope, false)
				return
			}
		}
		if cfg.DatabaseRecycle != nil {
			if match := databaseRecyclePath.FindStringSubmatch(canonical); match != nil {
				serveDedicatedDatabase(cfg, nodeID, w, r, match[1], match[2], strings.TrimPrefix(match[3], "/"), DatabaseRecycleScope, false)
				return
			}
		}
		if cfg.DatabaseMigrationCleanup != nil {
			if match := databaseMigrationCleanupPath.FindStringSubmatch(canonical); match != nil {
				serveDedicatedDatabase(cfg, nodeID, w, r, match[1], match[2], strings.TrimPrefix(match[3], "/"), DatabaseMigrationCleanupScope, false)
				return
			}
		}
		if cfg.DatabaseMigration != nil {
			if match := databaseMigrationPath.FindStringSubmatch(canonical); match != nil {
				serveDedicatedDatabase(cfg, nodeID, w, r, match[1], match[2], strings.TrimPrefix(match[3], "/"), DatabaseMigrationScope, false)
				return
			}
		}
		if cfg.DatabasePurge != nil {
			if match := databasePurgePath.FindStringSubmatch(canonical); match != nil {
				serveDedicatedDatabase(cfg, nodeID, w, r, match[1], match[2], strings.TrimPrefix(match[3], "/"), DatabasePurgeScope, false)
				return
			}
		}
		if cfg.DatabaseRestore != nil {
			if match := databaseRestorePath.FindStringSubmatch(canonical); match != nil {
				serveDedicatedDatabase(cfg, nodeID, w, r, match[1], match[2], strings.TrimPrefix(match[3], "/"), DatabaseRestoreScope, false)
				return
			}
		}
		if cfg.DatabaseNote != nil {
			if match := databaseNotePath.FindStringSubmatch(canonical); match != nil {
				serveDedicatedDatabase(cfg, nodeID, w, r, match[1], match[2], "", DatabaseNoteScope, false)
				return
			}
		}
		if cfg.SitePolicy != nil {
			if match := sitePolicyPath.FindStringSubmatch(canonical); match != nil {
				serveSitePolicy(cfg, nodeID, w, r, match[1], "", false, false)
				return
			}
			if match := sitePolicyTaskPath.FindStringSubmatch(canonical); match != nil {
				serveSitePolicy(cfg, nodeID, w, r, match[1], match[2], match[3] == "/continue", false)
				return
			}
			if match := siteEditTaskPath.FindStringSubmatch(canonical); cfg.EnableSiteEdit && match != nil {
				serveSitePolicy(cfg, nodeID, w, r, match[1], match[2], match[3] == "/continue", true)
				return
			}
		}
		if cfg.ImportCertificates != nil {
			if match := importCertificatePath.FindStringSubmatch(canonical); match != nil {
				serveCertificateTask(cfg, nodeID, w, r, match[1], match[2], match[3], ImportCertificateScope)
				return
			}
		}
		if cfg.RenewCertificates != nil {
			if match := latestRenewalPath.FindStringSubmatch(canonical); match != nil {
				serveCertificateTask(cfg, nodeID, w, r, match[1], "", "", RenewCertificateScope)
				return
			}
			if match := renewCertificatePath.FindStringSubmatch(canonical); match != nil {
				serveCertificateTask(cfg, nodeID, w, r, match[1], match[2], match[3], RenewCertificateScope)
				return
			}
		}
		if cfg.PreparedCertificates != nil {
			if match := preparedCertificatePath.FindStringSubmatch(canonical); match != nil {
				serveCertificateTask(cfg, nodeID, w, r, match[1], match[2], match[3], preparedCertificateScope)
				return
			}
		}
		if cfg.ReleaseReclaim != nil {
			if match := managedReclaimPath.FindStringSubmatch(canonical); match != nil {
				serveReleaseRetirement(cfg, nodeID, w, r, match[1], match[2], match[3], true)
				return
			}
		}
		if cfg.ReleaseRetire != nil {
			if match := managedRetirePath.FindStringSubmatch(canonical); match != nil {
				serveReleaseRetirement(cfg, nodeID, w, r, match[1], match[2], match[3], false)
				return
			}
		}
		if cfg.Activation != nil {
			if match := managedVersionsPath.FindStringSubmatch(canonical); match != nil {
				serveManagedVersions(cfg, nodeID, w, r, match[1])
				return
			}
			if match := managedActivationPath.FindStringSubmatch(canonical); match != nil {
				serveManagedActivation(cfg, nodeID, w, r, match[1], match[2], match[3], match[4])
				return
			}
		}
		if cfg.candidateSlots != nil {
			if match := targetDomainCandidatePath.FindStringSubmatch(canonical); match != nil {
				serveCandidate(cfg, nodeID, w, r, match[1], match[2], true)
				return
			}
			if match := candidatePath.FindStringSubmatch(canonical); match != nil {
				serveCandidate(cfg, nodeID, w, r, match[1], match[2], false)
				return
			}
		}
		if cfg.provisionSlots != nil {
			if cfg.PreparedCertificates != nil && cfg.Activation != nil {
				if match := deploymentPreflightPath.FindStringSubmatch(canonical); match != nil {
					serveProvision(cfg, nodeID, w, r, match[1], "", "", true)
					return
				}
			}
			if match := provisionCheckPath.FindStringSubmatch(canonical); match != nil {
				serveProvision(cfg, nodeID, w, r, match[1], "", "", false)
				return
			}
			if match := provisionRequestPath.FindStringSubmatch(canonical); match != nil {
				serveProvision(cfg, nodeID, w, r, match[1], match[2], match[3], false)
				return
			}
		}
		if cfg.domainSlots != nil {
			if match := domainPreflightPath.FindStringSubmatch(canonical); match != nil {
				serveDomainPreflight(cfg, nodeID, w, r, match[1])
				return
			}
			if cfg.DomainSwitch != nil {
				if match := domainSwitchPath.FindStringSubmatch(canonical); match != nil {
					serveDomainSwitch(cfg, nodeID, w, r, match[1], match[2], match[3])
					return
				}
			}
			if cfg.SiteAlias != nil {
				if match := siteAliasPath.FindStringSubmatch(canonical); match != nil {
					serveSiteAlias(cfg, nodeID, w, r, match[1], match[2], match[3])
					return
				}
			}
		}
		if cfg.ReadSiteOperations != nil {
			if match := siteOperationsPath.FindStringSubmatch(canonical); match != nil {
				serveSiteOperations(cfg, nodeID, w, r, match[1])
				return
			}
		}
		if cfg.SiteLifecycle != nil {
			if match := sourceHandoffDomainsPath.FindStringSubmatch(canonical); match != nil {
				serveSourceHandoffDomains(cfg, nodeID, w, r, match[1], match[2])
				return
			}
			if match := siteLifecyclePath.FindStringSubmatch(canonical); match != nil {
				serveSiteLifecycle(cfg, nodeID, w, r, match[1], match[2], match[3], match[5])
				return
			}
		}
		if cfg.SiteTargetHandoff != nil {
			if match := targetDomainAdoptionPath.FindStringSubmatch(canonical); match != nil {
				serveTargetDomainAdoption(cfg, nodeID, w, r, match[1], match[2], match[3])
				return
			}
			if match := targetDomainRuntimePath.FindStringSubmatch(canonical); match != nil {
				serveTargetDomainRuntime(cfg, nodeID, w, r, match[1], match[2], match[3])
				return
			}
			if cfg.HandoffDomainCertificate != nil {
				if match := targetHandoffDomainIngressPath.FindStringSubmatch(canonical); match != nil {
					serveTargetHandoffDomainIngress(cfg, nodeID, w, r, match[1], match[2], match[3])
					return
				}
				if match := targetHandoffDomainCertificatePath.FindStringSubmatch(canonical); match != nil {
					serveTargetHandoffDomainCertificate(cfg, nodeID, w, r, match[1], match[2], match[3], match[4])
					return
				}
			}
			if cfg.HandoffDomainPreparation != nil {
				if match := targetHandoffDomainPreparationPath.FindStringSubmatch(canonical); match != nil {
					serveTargetHandoffDomainPreparation(cfg, nodeID, w, r, match[1], match[2], match[3])
					return
				}
			}
			if cfg.HandoffDomainReservation != nil {
				if match := targetHandoffDomainReservationPath.FindStringSubmatch(canonical); match != nil {
					serveTargetHandoffDomainReservation(cfg, nodeID, w, r, match[1], match[2])
					return
				}
			}
			if cfg.handoffDomainSlots != nil {
				if match := targetHandoffDomainPreflightPath.FindStringSubmatch(canonical); match != nil {
					serveTargetHandoffDomainPreflight(cfg, nodeID, w, r, match[1], match[2])
					return
				}
			}
			if match := targetHandoffDomainPayloadPath.FindStringSubmatch(canonical); match != nil {
				serveTargetHandoff(cfg, nodeID, w, r, match[1], match[2], match[4], true)
				return
			}
			if match := siteTargetHandoffPath.FindStringSubmatch(canonical); match != nil {
				serveTargetHandoff(cfg, nodeID, w, r, match[1], match[2], match[4], false)
				return
			}
		}
		if cfg.SiteSourceRetirement != nil {
			if match := siteSourceRetirementPath.FindStringSubmatch(canonical); match != nil {
				serveSiteSourceRetirement(cfg, cfg.SiteSourceRetirement, nodeID, w, r, match[1], match[2], match[3] == "domain-retirement")
				return
			}
		}
		if cfg.SiteSourceHandoff != nil {
			if match := siteSourceHandoffPath.FindStringSubmatch(canonical); match != nil {
				serveSiteLifecycle(cfg, nodeID, w, r, match[1], "source-handoff", match[2], match[4])
				return
			}
		}
		if cfg.siteRecycleSlots != nil {
			if match := siteRecyclePreflightPath.FindStringSubmatch(canonical); match != nil {
				serveSiteRecyclePreflight(cfg, nodeID, w, r, match[1])
				return
			}
		}
		if cfg.CheckManagedSite != nil {
			if match := managedSiteHealthPath.FindStringSubmatch(canonical); match != nil {
				serveManagedSiteHealth(cfg, nodeID, w, r, match[1])
				return
			}
		}
		if cfg.ReadManagedSite != nil {
			if canonical == prefix+"sites" {
				serveManagedSites(cfg, nodeID, w, r, "")
				return
			}
			if match := managedSitePath.FindStringSubmatch(canonical); match != nil {
				serveManagedSites(cfg, nodeID, w, r, match[1])
				return
			}
		}
		if cfg.activationSlots != nil {
			if match := localActivationPath.FindStringSubmatch(canonical); match != nil {
				serveLocalActivation(cfg, nodeID, w, r, match)
				return
			}
		}
		if cfg.preflightSlots != nil {
			if match := preflightRoute.FindStringSubmatch(canonical); match != nil {
				servePreflight(cfg, nodeID, w, r, match[1])
				return
			}
		}
		if cfg.inbox != nil {
			if match := targetDomainReleasePath.FindStringSubmatch(canonical); match != nil {
				serveRelease(cfg, nodeID, w, r, match, true)
				return
			}
			if match := publishFaultsPath.FindStringSubmatch(canonical); match != nil {
				servePublishFaults(cfg, nodeID, w, r, match[1], match[2])
				return
			}
			if match := releaseRoute.FindStringSubmatch(canonical); match != nil {
				serveRelease(cfg, nodeID, w, r, match, false)
				return
			}
		}
		if cfg.SiteBuild != nil {
			if match := siteBuildRoute.FindStringSubmatch(canonical); match != nil {
				serveSiteBuild(cfg, nodeID, w, r, match[1], match[2])
				return
			}
		}
		if canonical != prefix+"node" && canonical != prefix+"openapi.json" {
			http.NotFound(w, r)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func addNodeHealth(ctx context.Context, cfg Config, node string, client access, report *Node, slots chan struct{}, web, certificates bool) {
	select {
	case slots <- struct{}{}:
		defer func() { <-slots }()
	default:
		if web {
			report.WebServerRuntime = "busy"
			if report.Nginx != nil {
				report.NginxRuntime = "busy"
			}
		}
		if certificates {
			report.Certificates = &NodeCertificateSummary{State: "busy"}
		}
		return
	}
	if web {
		check, done := context.WithTimeout(ctx, 1500*time.Millisecond)
		state := "unavailable"
		if cfg.CheckWebServerRuntime != nil && report.WebServerID != "" {
			state = cfg.CheckWebServerRuntime(check, report.WebServer, Instance{
				ID: report.WebServerID, Revision: report.WebServerRevision, Status: report.WebServerStatus,
			})
		} else if cfg.CheckNginxRuntime != nil && report.Nginx != nil {
			state = cfg.CheckNginxRuntime(check, *report.Nginx)
		}
		done()
		switch state {
		case "ready", "configuration_invalid", "module_missing", "unavailable", "busy":
		default:
			state = "unavailable"
		}
		if report.WebServerID != "" {
			report.WebServerRuntime = state
		}
		if report.Nginx != nil {
			report.NginxRuntime = state
		}
	}
	if certificates {
		check, done := context.WithTimeout(ctx, 750*time.Millisecond)
		defer done()
		report.Certificates = nodeCertificateSummary(check, cfg, node, client, time.Now())
	}
}

func failure(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"code": code})
}

// ListenAlongside opens a second socket on the same service and shares upload,
// candidate and task concurrency controls with the current endpoint.
func (s *Listener) ListenAlongside(address string) (net.Listener, error) {
	socket, err := net.Listen("tcp", address)
	if err != nil {
		return nil, err
	}
	go func() { _ = s.ServeTLS(socket, "", "") }()
	return socket, nil
}

func (s *Listener) CloseInitialSocket() { _ = s.socket.Close() }
