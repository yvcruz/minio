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
	Name    string    `json:"name"`
	Created time.Time `json:"created"`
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
	Effect      string   `json:"effect"`      // Allow or Deny
	Bucket      string   `json:"bucket"`      // e.g. "*" or "backups"
	Prefix      string   `json:"prefix"`      // e.g. "" or "2026/*"
	AccessLevel string   `json:"accessLevel"` // read, write, readwrite, list, admin, custom
	Actions     []string `json:"actions"`
	Summary     string   `json:"summary"`
}

// Backend abstracts MinIO internals so internal/adminconsole stays decoupled from cmd.
type Backend interface {
	ClusterSummary(ctx context.Context) ClusterSummary
	SessionSecret() []byte

	// Console users persistence (stored in .minio.sys cluster metadata).
	LoadConsoleUsers(ctx context.Context) (*ConsoleUsersStore, error)
	SaveConsoleUsers(ctx context.Context, store *ConsoleUsersStore) error

	// Buckets & Objects
	ListBuckets(ctx context.Context) ([]BucketSummary, error)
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

	ListServiceAccounts(ctx context.Context, parentUser string) ([]ServiceAccountSummary, error)
	CreateServiceAccount(ctx context.Context, parentUser, name, description string) (*CreatedCredential, error)
	DeleteServiceAccount(ctx context.Context, accessKey string) error

	ListPolicies(ctx context.Context) ([]PolicySummary, error)
	SavePolicy(ctx context.Context, name, policyJSON string) error
	DeletePolicy(ctx context.Context, name string) error
	AttachPolicyToUser(ctx context.Context, accessKey, policyName string) error

	// Custom Seamless Read/Write Rules
	ListRWRules(ctx context.Context) ([]rwrules.Rule, error)
	SaveRWRules(ctx context.Context, rules []rwrules.Rule) error
}
