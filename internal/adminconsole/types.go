package adminconsole

import (
	"context"
	"io"
	"time"

	"github.com/minio/minio/internal/rwrules"
)

// Role defines the three-tier console RBAC hierarchy.
type Role string

const (
	// RoleSudo has full console privileges including console user/role management.
	RoleSudo Role = "sudo"
	// RoleAdmin manages MinIO users, credentials, buckets, objects, and policies.
	RoleAdmin Role = "admin"
	// RoleStandard has scoped bucket/object browsing and self-service password change.
	RoleStandard Role = "standard-user"
)

// ValidRole returns true if r is a recognized console role.
func ValidRole(r Role) bool {
	return r == RoleSudo || r == RoleAdmin || r == RoleStandard
}

// RoleRank returns privilege level for hierarchy checks.
func RoleRank(r Role) int {
	switch r {
	case RoleSudo:
		return 3
	case RoleAdmin:
		return 2
	case RoleStandard:
		return 1
	default:
		return 0
	}
}

// ConsoleUser represents an account in the separate console authentication store.
type ConsoleUser struct {
	Username       string    `json:"username"`
	PasswordHash   string    `json:"passwordHash,omitempty"`
	Role           Role      `json:"role"`
	Enabled        bool      `json:"enabled"`
	AllowedBuckets []string  `json:"allowedBuckets,omitempty"`
	CreatedAt      time.Time `json:"createdAt"`
	UpdatedAt      time.Time `json:"updatedAt"`
}

// ConsoleUsersStore holds all console users persisted in cluster metadata.
type ConsoleUsersStore struct {
	Version int           `json:"version"`
	Users   []ConsoleUser `json:"users"`
}

// ClusterSummary contains cluster & fork build metadata for the dashboard.
type ClusterSummary struct {
	ForkVersion    string `json:"forkVersion"`
	ForkOrigin     string `json:"forkOrigin"`
	ReleaseTag     string `json:"releaseTag"`
	CommitID       string `json:"commitId"`
	GoVersion      string `json:"goVersion"`
	BucketCount    int    `json:"bucketCount"`
	DeploymentID   string `json:"deploymentId"`
	ObjectLayerOK  bool   `json:"objectLayerOk"`
	IAMInitialized bool   `json:"iamInitialized"`
}

// BucketSummary represents a bucket entry.
type BucketSummary struct {
	Name         string    `json:"name"`
	Created      time.Time `json:"created"`
	ObjectsCount uint64    `json:"objectsCount"`
	Size         uint64    `json:"size"`
	Versioning   string    `json:"versioning,omitempty"`
	HasPolicy    bool      `json:"hasPolicy"`
}

// DriveDetail represents a single physical drive on a cluster node.
type DriveDetail struct {
	Path       string `json:"path"`
	State      string `json:"state"`
	UsedSpace  uint64 `json:"usedSpace"`
	TotalSpace uint64 `json:"totalSpace"`
	PoolIndex  int    `json:"poolIndex"`
	SetIndex   int    `json:"setIndex"`
}

// NodeDetail represents a MinIO peer node in the cluster.
type NodeDetail struct {
	Endpoint    string            `json:"endpoint"`
	State       string            `json:"state"`
	Version     string            `json:"version"`
	Uptime      int64             `json:"uptime"`
	IsLeader    bool              `json:"isLeader"`
	NumCPU      int               `json:"numCpu"`
	MemAlloc    uint64            `json:"memAlloc"`
	Network     map[string]string `json:"network,omitempty"`
	DrivesOK    int               `json:"drivesOk"`
	DrivesTotal int               `json:"drivesTotal"`
	Drives      []DriveDetail     `json:"drives"`
}

// AllAccessKeysSummary lists root, service-account, and STS keys.
type AllAccessKeysSummary struct {
	RootAccessKey   string                  `json:"rootAccessKey"`
	ServiceAccounts []ServiceAccountSummary `json:"serviceAccounts"`
}

// ServerLogEntry represents a MinIO server log line.
type ServerLogEntry struct {
	Time    string `json:"time"`
	Level   string `json:"level"`
	Message string `json:"message"`
}

// ConsoleActivityEntry records console auth and administrative actions.
type ConsoleActivityEntry struct {
	Time     time.Time `json:"time"`
	Username string    `json:"username"`
	Role     Role      `json:"role"`
	SourceIP string    `json:"sourceIp"`
	Action   string    `json:"action"`
	Detail   string    `json:"detail,omitempty"`
}

// MonitoringInfo holds cluster runtime telemetry, server logs, and console activity.
type MonitoringInfo struct {
	Goroutines      int                    `json:"goroutines"`
	Nodes           []NodeDetail           `json:"nodes"`
	ServerLogs      []ServerLogEntry       `json:"serverLogs"`
	ConsoleActivity []ConsoleActivityEntry `json:"consoleActivity"`
}

// ClusterDetails holds full cluster, node, drive, and data usage info.
type ClusterDetails struct {
	Summary       ClusterSummary `json:"summary"`
	TotalCapacity uint64         `json:"totalCapacity"`
	UsedCapacity  uint64         `json:"usedCapacity"`
	ObjectsCount  uint64         `json:"objectsCount"`
	VersionsCount uint64         `json:"versionsCount"`
	DeleteMarkers uint64         `json:"deleteMarkers"`
	OnlineDrives  int            `json:"onlineDrives"`
	OfflineDrives int            `json:"offlineDrives"`
	HealingActive bool           `json:"healingActive"`
	Nodes         []NodeDetail   `json:"nodes"`
}

// BucketDetail holds per-bucket usage, config, bucket policy, and matching R/W rules.
type BucketDetail struct {
	Name            string            `json:"name"`
	Created         time.Time         `json:"created"`
	Size            uint64            `json:"size"`
	ObjectsCount    uint64            `json:"objectsCount"`
	VersionsCount   uint64            `json:"versionsCount"`
	DeleteMarkers   uint64            `json:"deleteMarkers"`
	Versioning      string            `json:"versioning"`
	ObjectLock      bool              `json:"objectLock"`
	QuotaBytes      uint64            `json:"quotaBytes"`
	PolicyJSON      string            `json:"policyJson"`
	PlainRules      []PlainPolicyRule `json:"plainRules"`
	PolicySummary   []string          `json:"policySummary"`
	MatchingRWRules []string          `json:"matchingRwRules"`
}

// ObjectEntry represents a folder prefix or object inside a bucket.
type ObjectEntry struct {
	Key          string    `json:"key"`
	Name         string    `json:"name"`
	IsDir        bool      `json:"isDir"`
	Size         int64     `json:"size"`
	ETag         string    `json:"etag,omitempty"`
	ContentType  string    `json:"contentType,omitempty"`
	LastModified time.Time `json:"lastModified,omitempty"`
}

// ListObjectsResult contains folder prefixes and objects for a prefix view.
type ListObjectsResult struct {
	Bucket      string        `json:"bucket"`
	Prefix      string        `json:"prefix"`
	Entries     []ObjectEntry `json:"entries"`
	IsTruncated bool          `json:"isTruncated"`
}

// MinIOUserSummary represents a MinIO IAM user.
type MinIOUserSummary struct {
	AccessKey  string   `json:"accessKey"`
	Status     string   `json:"status"`
	PolicyName string   `json:"policyName,omitempty"`
	MemberOf   []string `json:"memberOf,omitempty"`
}

// ServiceAccountSummary represents a MinIO service account / access key credential.
type ServiceAccountSummary struct {
	AccessKey   string     `json:"accessKey"`
	ParentUser  string     `json:"parentUser,omitempty"`
	Name        string     `json:"name,omitempty"`
	Description string     `json:"description,omitempty"`
	AccountType string     `json:"accountType,omitempty"`
	Expiration  *time.Time `json:"expiration,omitempty"`
}

// CreatedCredential returns newly generated access/secret keys once upon creation.
type CreatedCredential struct {
	AccessKey string `json:"accessKey"`
	SecretKey string `json:"secretKey"`
}

// PolicySummary represents a named MinIO IAM policy with JSON and plain-language view.
type PolicySummary struct {
	Name       string            `json:"name"`
	PolicyJSON string            `json:"policyJson"`
	PlainRules []PlainPolicyRule `json:"plainRules"`
}

// PlainPolicyRule is a human-readable representation of an IAM policy statement.
type PlainPolicyRule struct {
	StatementIndex int      `json:"statementIndex"`
	Sid            string   `json:"sid,omitempty"`
	Effect         string   `json:"effect"`      // Allow or Deny
	Bucket         string   `json:"bucket"`      // e.g. "*" or "backups"
	Prefix         string   `json:"prefix"`      // e.g. "" or "2026/*"
	AccessLevel    string   `json:"accessLevel"` // read, write, readwrite, list, admin, custom
	Actions        []string `json:"actions"`
	Resources      []string `json:"resources,omitempty"`
	ConditionsText string   `json:"conditionsText,omitempty"`
	Summary        string   `json:"summary"`
}

// Backend abstracts MinIO internals so internal/adminconsole stays decoupled from cmd.
type Backend interface {
	ClusterSummary(ctx context.Context) ClusterSummary
	ClusterDetails(ctx context.Context) ClusterDetails
	SessionSecret() []byte

	// Console users persistence (stored in .minio.sys cluster metadata).
	LoadConsoleUsers(ctx context.Context) (*ConsoleUsersStore, error)
	SaveConsoleUsers(ctx context.Context, store *ConsoleUsersStore) error

	// Buckets & Objects
	ListBuckets(ctx context.Context) ([]BucketSummary, error)
	GetBucketDetail(ctx context.Context, bucket string) (*BucketDetail, error)
	SetBucketPolicy(ctx context.Context, bucket, policyJSON string) error
	DeleteBucketPolicy(ctx context.Context, bucket string) error
	CreateBucket(ctx context.Context, bucket string) error
	DeleteBucket(ctx context.Context, bucket string) error
	ListObjects(ctx context.Context, bucket, prefix string, maxKeys int) (*ListObjectsResult, error)
	CreateFolder(ctx context.Context, bucket, prefix string) error
	PutObject(ctx context.Context, bucket, key string, r io.Reader, size int64, contentType string) error
	GetObject(ctx context.Context, bucket, key string) (io.ReadCloser, int64, string, error)
	DeleteObject(ctx context.Context, bucket, key string) error

	// MinIO IAM Users, Credentials & Policies
	ListMinIOUsers(ctx context.Context) ([]MinIOUserSummary, error)
	CreateMinIOUser(ctx context.Context, accessKey, secretKey string) error
	SetMinIOUserStatus(ctx context.Context, accessKey string, enabled bool) error
	DeleteMinIOUser(ctx context.Context, accessKey string) error

	ListAllAccessKeys(ctx context.Context) (*AllAccessKeysSummary, error)
	ListServiceAccounts(ctx context.Context, parentUser string) ([]ServiceAccountSummary, error)
	CreateServiceAccount(ctx context.Context, parentUser, name, description string) (*CreatedCredential, error)
	DeleteServiceAccount(ctx context.Context, accessKey string) error

	GetServerLogs(ctx context.Context, limit int) ([]ServerLogEntry, error)

	ListPolicies(ctx context.Context) ([]PolicySummary, error)
	SavePolicy(ctx context.Context, name, policyJSON string) error
	DeletePolicy(ctx context.Context, name string) error
	AttachPolicyToUser(ctx context.Context, accessKey, policyName string) error

	// Custom Seamless Read/Write Rules
	ListRWRules(ctx context.Context) ([]rwrules.Rule, error)
	SaveRWRules(ctx context.Context, rules []rwrules.Rule) error
}
