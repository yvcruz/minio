package adminconsole

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/minio/minio/internal/rwrules"
)

type mockBackend struct {
	store *ConsoleUsersStore
}

func (m *mockBackend) ClusterSummary(context.Context) ClusterSummary {
	return ClusterSummary{ForkVersion: "0.3.0-yvcruz.1", ObjectLayerOK: true, IAMInitialized: true}
}
func (m *mockBackend) ClusterDetails(context.Context) ClusterDetails {
	return ClusterDetails{Summary: m.ClusterSummary(context.Background())}
}
func (m *mockBackend) GetBucketDetail(_ context.Context, bucket string) (*BucketDetail, error) {
	return &BucketDetail{Name: bucket, Versioning: "Off"}, nil
}
func (m *mockBackend) SetBucketPolicy(context.Context, string, string) error { return nil }
func (m *mockBackend) DeleteBucketPolicy(context.Context, string) error      { return nil }
func (m *mockBackend) SessionSecret() []byte                                 { return []byte("01234567890123456789012345678901") }
func (m *mockBackend) LoadConsoleUsers(context.Context) (*ConsoleUsersStore, error) {
	if m.store == nil {
		return &ConsoleUsersStore{Version: 1}, nil
	}
	return m.store, nil
}
func (m *mockBackend) SaveConsoleUsers(_ context.Context, s *ConsoleUsersStore) error {
	m.store = s
	return nil
}
func (m *mockBackend) ListBuckets(context.Context) ([]BucketSummary, error) {
	return []BucketSummary{{Name: "alpha"}, {Name: "beta"}}, nil
}
func (m *mockBackend) CreateBucket(context.Context, string) error { return nil }
func (m *mockBackend) DeleteBucket(context.Context, string) error { return nil }
func (m *mockBackend) ListObjects(context.Context, string, string, int) (*ListObjectsResult, error) {
	return &ListObjectsResult{}, nil
}
func (m *mockBackend) CreateFolder(context.Context, string, string) error { return nil }
func (m *mockBackend) PutObject(context.Context, string, string, io.Reader, int64, string) error {
	return nil
}
func (m *mockBackend) GetObject(context.Context, string, string) (io.ReadCloser, int64, string, error) {
	return io.NopCloser(strings.NewReader("ok")), 2, "text/plain", nil
}
func (m *mockBackend) DeleteObject(context.Context, string, string) error         { return nil }
func (m *mockBackend) ListMinIOUsers(context.Context) ([]MinIOUserSummary, error) { return nil, nil }
func (m *mockBackend) CreateMinIOUser(context.Context, string, string) error      { return nil }
func (m *mockBackend) SetMinIOUserStatus(context.Context, string, bool) error     { return nil }
func (m *mockBackend) DeleteMinIOUser(context.Context, string) error              { return nil }
func (m *mockBackend) ListServiceAccounts(context.Context, string) ([]ServiceAccountSummary, error) {
	return nil, nil
}
func (m *mockBackend) CreateServiceAccount(context.Context, string, string, string) (*CreatedCredential, error) {
	return &CreatedCredential{AccessKey: "ak", SecretKey: "sk"}, nil
}
func (m *mockBackend) DeleteServiceAccount(context.Context, string) error { return nil }
func (m *mockBackend) ListAllAccessKeys(context.Context) (*AllAccessKeysSummary, error) {
	return &AllAccessKeysSummary{RootAccessKey: "minioadmin"}, nil
}
func (m *mockBackend) GetServerLogs(context.Context, int) ([]ServerLogEntry, error) {
	return nil, nil
}
func (m *mockBackend) ListPolicies(context.Context) ([]PolicySummary, error)    { return nil, nil }
func (m *mockBackend) SavePolicy(context.Context, string, string) error         { return nil }
func (m *mockBackend) DeletePolicy(context.Context, string) error               { return nil }
func (m *mockBackend) AttachPolicyToUser(context.Context, string, string) error { return nil }
func (m *mockBackend) ListRWRules(context.Context) ([]rwrules.Rule, error)      { return nil, nil }
func (m *mockBackend) SaveRWRules(context.Context, []rwrules.Rule) error        { return nil }

func TestRoleHierarchyAndCSRF(t *testing.T) {
	t.Setenv("MINIO_CONSOLE_SUDO_USER", "root-sudo")
	t.Setenv("MINIO_CONSOLE_SUDO_PASSWORD", "SudoPass123!")

	srv := NewServer(&mockBackend{}, false)
	h := srv.Handler()

	// 1. Login as sudo
	loginBody, _ := json.Marshal(map[string]string{"username": "root-sudo", "password": "SudoPass123!"})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewReader(loginBody))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("sudo login failed: %d %s", rec.Code, rec.Body.String())
	}
	var loginResp struct {
		CSRFToken string `json:"csrfToken"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &loginResp)
	cookie := rec.Result().Cookies()[0]

	// 2. CSRF required on POST
	createAdminBody, _ := json.Marshal(map[string]any{"username": "op-admin", "password": "AdminPass123!", "role": "admin"})
	req = httptest.NewRequest(http.MethodPost, "/api/v1/console/users", bytes.NewReader(createAdminBody))
	req.AddCookie(cookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF, got %d", rec.Code)
	}

	// 3. Create admin with CSRF
	req = httptest.NewRequest(http.MethodPost, "/api/v1/console/users", bytes.NewReader(createAdminBody))
	req.AddCookie(cookie)
	req.Header.Set("X-CSRF-Token", loginResp.CSRFToken)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 creating admin, got %d %s", rec.Code, rec.Body.String())
	}

	// 4. Login as admin and verify sudo-only route is blocked (403)
	adminLogin, _ := json.Marshal(map[string]string{"username": "op-admin", "password": "AdminPass123!"})
	req = httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewReader(adminLogin))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("admin login failed: %d", rec.Code)
	}
	adminCookie := rec.Result().Cookies()[0]

	req = httptest.NewRequest(http.MethodGet, "/api/v1/console/users", nil)
	req.AddCookie(adminCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for admin accessing sudo route, got %d", rec.Code)
	}
}

func TestPlainPolicyRoundTrip(t *testing.T) {
	jsonStr, err := BuildPolicyJSONFromPlain([]PlainPolicyRule{
		{Effect: "Allow", Bucket: "backups", Prefix: "2026", AccessLevel: "read"},
	})
	if err != nil {
		t.Fatalf("BuildPolicyJSONFromPlain: %v", err)
	}
	rules, err := ExplainPolicyJSON(jsonStr)
	if err != nil {
		t.Fatalf("ExplainPolicyJSON: %v", err)
	}
	if len(rules) == 0 || !strings.Contains(rules[0].Summary, "backups") {
		t.Fatalf("unexpected plain summary: %+v", rules)
	}
}

func TestExplainBucketPolicyWithConditionsAndDedup(t *testing.T) {
	raw := `{
		"Version": "2012-10-17",
		"Statement": [
			{
				"Sid": "DenyBlockedIPs",
				"Effect": "Deny",
				"Principal": {"AWS": ["*"]},
				"Action": ["s3:*"],
				"Resource": ["arn:aws:s3:::status", "arn:aws:s3:::status/*"],
				"Condition": {"IpAddress": {"aws:SourceIp": ["198.51.100.0/24"]}}
			}
		]
	}`
	rules, err := ExplainPolicyJSON(raw)
	if err != nil {
		t.Fatalf("ExplainPolicyJSON: %v", err)
	}
	if len(rules) != 1 {
		t.Fatalf("expected 1 consolidated rule, got %d", len(rules))
	}
	if !strings.Contains(rules[0].Summary, "198.51.100.0/24") {
		t.Fatalf("expected IP condition in summary, got %q", rules[0].Summary)
	}
	summary := SummarizeBucketPolicy("status", rules, nil)
	if len(summary) < 2 {
		t.Fatalf("expected consolidated summary lines, got %+v", summary)
	}
}

type statusMockBackend struct {
	mockBackend
	users map[string]string
}

func (m *statusMockBackend) ListMinIOUsers(context.Context) ([]MinIOUserSummary, error) {
	out := make([]MinIOUserSummary, 0, len(m.users))
	for ak, st := range m.users {
		out = append(out, MinIOUserSummary{AccessKey: ak, Status: st})
	}
	return out, nil
}

func (m *statusMockBackend) SetMinIOUserStatus(_ context.Context, accessKey string, enabled bool) error {
	if _, ok := m.users[accessKey]; !ok {
		return errors.New("user does not exist")
	}
	if enabled {
		m.users[accessKey] = "enabled"
	} else {
		m.users[accessKey] = "disabled"
	}
	return nil
}

func TestSetMinIOUserStatusEndpoint(t *testing.T) {
	t.Setenv("MINIO_CONSOLE_SUDO_USER", "root-sudo")
	t.Setenv("MINIO_CONSOLE_SUDO_PASSWORD", "SudoPass123!")

	backend := &statusMockBackend{
		users: map[string]string{"s3user1": "enabled"},
	}
	srv := NewServer(backend, false)
	h := srv.Handler()

	// Login as bootstrap sudo
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"username":"root-sudo","password":"SudoPass123!"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("sudo login failed: %d %s", rec.Code, rec.Body.String())
	}
	var loginResp struct {
		CSRFToken string `json:"csrfToken"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&loginResp); err != nil {
		t.Fatalf("decode loginResp: %v", err)
	}
	cookie := rec.Result().Cookies()[0]

	// Disable s3user1
	req = httptest.NewRequest(http.MethodPut, "/api/v1/iam/users/s3user1/status", strings.NewReader(`{"enabled":false}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", loginResp.CSRFToken)
	req.AddCookie(cookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("disable s3user1 failed: %d %s", rec.Code, rec.Body.String())
	}
	if backend.users["s3user1"] != "disabled" {
		t.Fatalf("expected s3user1 to be disabled, got %q", backend.users["s3user1"])
	}

	// Re-enable s3user1
	req = httptest.NewRequest(http.MethodPut, "/api/v1/iam/users/s3user1/status", strings.NewReader(`{"enabled":true}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", loginResp.CSRFToken)
	req.AddCookie(cookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("enable s3user1 failed: %d %s", rec.Code, rec.Body.String())
	}
	if backend.users["s3user1"] != "enabled" {
		t.Fatalf("expected s3user1 to be enabled, got %q", backend.users["s3user1"])
	}
}
