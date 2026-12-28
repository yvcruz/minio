package adminconsole

import (
	"context"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/minio/minio/internal/rwrules"
)

//go:embed ui/*
var uiFS embed.FS

// Server serves the custom MinIO Admin Console API and light-theme web UI.
type Server struct {
	backend  Backend
	tlsOn    bool
	limiter  *loginLimiter
	mu       sync.Mutex // serializes console user store updates
	actMu    sync.Mutex
	activity []ConsoleActivityEntry
}

// NewServer creates a new custom admin console handler.
func NewServer(backend Backend, tlsOn bool) *Server {
	return &Server{
		backend: backend,
		tlsOn:   tlsOn,
		limiter: newLoginLimiter(),
	}
}

// Handler returns the HTTP handler with security headers and routing.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	// Auth endpoints
	mux.HandleFunc("POST /api/v1/auth/login", s.handleLogin)
	mux.HandleFunc("POST /api/v1/auth/logout", s.withAuth(RoleStandard, s.handleLogout))
	mux.HandleFunc("GET /api/v1/auth/me", s.withAuth(RoleStandard, s.handleMe))
	mux.HandleFunc("POST /api/v1/auth/password", s.withAuth(RoleStandard, s.handleChangeOwnPassword))

	// Cluster overview
	mux.HandleFunc("GET /api/v1/cluster/info", s.withAuth(RoleStandard, s.handleClusterInfo))
	mux.HandleFunc("GET /api/v1/cluster/details", s.withAuth(RoleStandard, s.handleClusterDetails))

	// Buckets & Objects
	mux.HandleFunc("GET /api/v1/buckets", s.withAuth(RoleStandard, s.handleListBuckets))
	mux.HandleFunc("POST /api/v1/buckets", s.withAuth(RoleAdmin, s.handleCreateBucket))
	mux.HandleFunc("DELETE /api/v1/buckets/{bucket}", s.withAuth(RoleAdmin, s.handleDeleteBucket))
	mux.HandleFunc("GET /api/v1/buckets/{bucket}/details", s.withAuth(RoleStandard, s.handleBucketDetails))
	mux.HandleFunc("PUT /api/v1/buckets/{bucket}/policy", s.withAuth(RoleAdmin, s.handleSetBucketPolicy))
	mux.HandleFunc("DELETE /api/v1/buckets/{bucket}/policy", s.withAuth(RoleAdmin, s.handleDeleteBucketPolicy))

	mux.HandleFunc("GET /api/v1/buckets/{bucket}/objects", s.withAuth(RoleStandard, s.handleListObjects))
	mux.HandleFunc("POST /api/v1/buckets/{bucket}/folder", s.withAuth(RoleStandard, s.handleCreateFolder))
	mux.HandleFunc("POST /api/v1/buckets/{bucket}/upload", s.withAuth(RoleStandard, s.handleUploadObject))
	mux.HandleFunc("GET /api/v1/buckets/{bucket}/download", s.withAuth(RoleStandard, s.handleDownloadObject))
	mux.HandleFunc("DELETE /api/v1/buckets/{bucket}/objects", s.withAuth(RoleStandard, s.handleDeleteObject))

	// MinIO IAM Users, Credentials & Granular Policies (admin & sudo)
	mux.HandleFunc("GET /api/v1/iam/users", s.withAuth(RoleAdmin, s.handleListMinIOUsers))
	mux.HandleFunc("POST /api/v1/iam/users", s.withAuth(RoleAdmin, s.handleCreateMinIOUser))
	mux.HandleFunc("PUT /api/v1/iam/users/{accessKey}/status", s.withAuth(RoleAdmin, s.handleSetMinIOUserStatus))
	mux.HandleFunc("DELETE /api/v1/iam/users/{accessKey}", s.withAuth(RoleAdmin, s.handleDeleteMinIOUser))

	mux.HandleFunc("GET /api/v1/iam/users/{accessKey}/credentials", s.withAuth(RoleAdmin, s.handleListServiceAccounts))
	mux.HandleFunc("POST /api/v1/iam/users/{accessKey}/credentials", s.withAuth(RoleAdmin, s.handleCreateServiceAccount))
	mux.HandleFunc("DELETE /api/v1/iam/credentials/{accessKey}", s.withAuth(RoleAdmin, s.handleDeleteServiceAccount))
	mux.HandleFunc("GET /api/v1/iam/keys", s.withAuth(RoleAdmin, s.handleListAllAccessKeys))
	mux.HandleFunc("GET /api/v1/monitoring", s.withAuth(RoleAdmin, s.handleMonitoring))

	mux.HandleFunc("GET /api/v1/iam/policies", s.withAuth(RoleAdmin, s.handleListPolicies))
	mux.HandleFunc("POST /api/v1/iam/policies", s.withAuth(RoleAdmin, s.handleSavePolicy))
	mux.HandleFunc("DELETE /api/v1/iam/policies/{name}", s.withAuth(RoleAdmin, s.handleDeletePolicy))
	mux.HandleFunc("POST /api/v1/iam/policies/explain", s.withAuth(RoleAdmin, s.handleExplainOrBuildPolicy))
	mux.HandleFunc("POST /api/v1/iam/policies/attach", s.withAuth(RoleAdmin, s.handleAttachPolicy))

	// Custom Seamless Read/Write Rules (admin & sudo)
	mux.HandleFunc("GET /api/v1/rwrules", s.withAuth(RoleAdmin, s.handleListRWRules))
	mux.HandleFunc("POST /api/v1/rwrules", s.withAuth(RoleAdmin, s.handleSaveRWRule))
	mux.HandleFunc("DELETE /api/v1/rwrules/{id}", s.withAuth(RoleAdmin, s.handleDeleteRWRule))

	// Console Users & Role Hierarchy Management (SUDO ONLY)
	mux.HandleFunc("GET /api/v1/console/users", s.withAuth(RoleSudo, s.handleListConsoleUsers))
	mux.HandleFunc("POST /api/v1/console/users", s.withAuth(RoleSudo, s.handleCreateConsoleUser))
	mux.HandleFunc("PUT /api/v1/console/users/{username}", s.withAuth(RoleSudo, s.handleUpdateConsoleUser))
	mux.HandleFunc("DELETE /api/v1/console/users/{username}", s.withAuth(RoleSudo, s.handleDeleteConsoleUser))

	// Static embedded UI
	sub, err := fs.Sub(uiFS, "ui")
	if err != nil {
		panic(err)
	}
	fileServer := http.FileServer(http.FS(sub))
	mux.Handle("/", fileServer)

	return s.securityHeaders(mux)
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none';")
		next.ServeHTTP(w, r)
	})
}

type authedHandler func(w http.ResponseWriter, r *http.Request, claims *sessionClaims, user *ConsoleUser)

func (s *Server) withAuth(minRole Role, fn authedHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie(sessionCookieName)
		if err != nil || cookie.Value == "" {
			writeJSONError(w, http.StatusUnauthorized, "authentication required")
			return
		}
		claims, err := verifySession(s.backend.SessionSecret(), cookie.Value)
		if err != nil {
			writeJSONError(w, http.StatusUnauthorized, "invalid or expired session")
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
			csrfHdr := r.Header.Get("X-CSRF-Token")
			if subtle.ConstantTimeCompare([]byte(csrfHdr), []byte(claims.CSRF)) != 1 {
				writeJSONError(w, http.StatusForbidden, "invalid CSRF token")
				return
			}
		}

		store, err := s.ensureConsoleStore(r.Context())
		if err != nil {
			writeJSONError(w, http.StatusServiceUnavailable, "console user store unavailable")
			return
		}
		var current *ConsoleUser
		for i := range store.Users {
			if store.Users[i].Username == claims.Username {
				u := store.Users[i]
				current = &u
				break
			}
		}
		if current == nil || !current.Enabled {
			writeJSONError(w, http.StatusUnauthorized, "account disabled or removed")
			return
		}
		if RoleRank(current.Role) < RoleRank(minRole) {
			writeJSONError(w, http.StatusForbidden, fmt.Sprintf("requires %s role", minRole))
			return
		}
		fn(w, r, claims, current)
	}
}

// ensureConsoleStore loads console users and bootstraps the initial sudo account if empty.
func (s *Server) ensureConsoleStore(ctx context.Context) (*ConsoleUsersStore, error) {
	store, err := s.backend.LoadConsoleUsers(ctx)
	if err == nil && store != nil && len(store.Users) > 0 {
		return store, nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	store, err = s.backend.LoadConsoleUsers(ctx)
	if err == nil && store != nil && len(store.Users) > 0 {
		return store, nil
	}

	sudoUser := strings.TrimSpace(os.Getenv("MINIO_CONSOLE_SUDO_USER"))
	if sudoUser == "" {
		sudoUser = "console-sudo"
	}
	sudoPass := os.Getenv("MINIO_CONSOLE_SUDO_PASSWORD")
	generated := false
	if len(sudoPass) < 8 {
		sudoPass = randomHex(10) // 20 hex chars
		generated = true
	}
	hash, err := hashPassword(sudoPass)
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	newStore := &ConsoleUsersStore{
		Version: 1,
		Users: []ConsoleUser{
			{
				Username:     sudoUser,
				PasswordHash: hash,
				Role:         RoleSudo,
				Enabled:      true,
				CreatedAt:    now,
				UpdatedAt:    now,
			},
		},
	}
	if err := s.backend.SaveConsoleUsers(ctx, newStore); err != nil {
		return nil, err
	}
	if generated {
		fmt.Fprintf(os.Stderr, "\n[ADMIN-CONSOLE] Bootstrapped initial SUDO account: username=%q password=%q (change immediately or set MINIO_CONSOLE_SUDO_USER / MINIO_CONSOLE_SUDO_PASSWORD)\n\n", sudoUser, sudoPass)
	}
	return newStore, nil
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if !s.limiter.Allow(r) {
		writeJSONError(w, http.StatusTooManyRequests, "too many login attempts; try again later")
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	store, err := s.ensureConsoleStore(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusServiceUnavailable, "storage layer not ready: "+err.Error())
		return
	}

	var matched *ConsoleUser
	for i := range store.Users {
		if store.Users[i].Username == req.Username {
			u := store.Users[i]
			matched = &u
			break
		}
	}
	if matched == nil || !matched.Enabled || !verifyPassword(matched.PasswordHash, req.Password) {
		writeJSONError(w, http.StatusUnauthorized, "invalid console credentials")
		return
	}

	csrf := randomHex(16)
	claims := sessionClaims{
		Username: matched.Username,
		Role:     matched.Role,
		CSRF:     csrf,
		Exp:      time.Now().Add(sessionTTL).Unix(),
	}
	token, err := signSession(s.backend.SessionSecret(), claims)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to create session")
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Secure:   s.tlsOn,
		MaxAge:   int(sessionTTL.Seconds()),
	})

	matched.PasswordHash = ""
	s.recordActivity(matched.Username, matched.Role, r.RemoteAddr, "login", "Console login succeeded")
	writeJSON(w, http.StatusOK, map[string]any{
		"user":      matched,
		"csrfToken": csrf,
	})
}

func (s *Server) recordActivity(username string, role Role, remoteAddr, action, detail string) {
	s.actMu.Lock()
	defer s.actMu.Unlock()
	s.activity = append([]ConsoleActivityEntry{{
		Time:     time.Now().UTC(),
		Username: username,
		Role:     role,
		SourceIP: remoteAddr,
		Action:   action,
		Detail:   detail,
	}}, s.activity...)
	if len(s.activity) > 100 {
		s.activity = s.activity[:100]
	}
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request, _ *sessionClaims, _ *ConsoleUser) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Secure:   s.tlsOn,
		MaxAge:   -1,
	})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleMe(w http.ResponseWriter, _ *http.Request, claims *sessionClaims, user *ConsoleUser) {
	u := *user
	u.PasswordHash = ""
	s.actMu.Lock()
	personal := make([]ConsoleActivityEntry, 0, 10)
	for _, a := range s.activity {
		if a.Username == user.Username {
			personal = append(personal, a)
			if len(personal) >= 10 {
				break
			}
		}
	}
	s.actMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"user":           u,
		"csrfToken":      claims.CSRF,
		"sessionExpires": time.Unix(claims.Exp, 0).UTC(),
		"tlsActive":      s.tlsOn,
		"recentActivity": personal,
	})
}

func (s *Server) handleChangeOwnPassword(w http.ResponseWriter, r *http.Request, _ *sessionClaims, user *ConsoleUser) {
	var req struct {
		CurrentPassword string `json:"currentPassword"`
		NewPassword     string `json:"newPassword"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	store, err := s.backend.LoadConsoleUsers(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	for i := range store.Users {
		if store.Users[i].Username == user.Username {
			if !verifyPassword(store.Users[i].PasswordHash, req.CurrentPassword) {
				writeJSONError(w, http.StatusUnauthorized, "current password is incorrect")
				return
			}
			hash, err := hashPassword(req.NewPassword)
			if err != nil {
				writeJSONError(w, http.StatusBadRequest, err.Error())
				return
			}
			store.Users[i].PasswordHash = hash
			store.Users[i].UpdatedAt = time.Now().UTC()
			if err := s.backend.SaveConsoleUsers(r.Context(), store); err != nil {
				writeJSONError(w, http.StatusInternalServerError, err.Error())
				return
			}
			writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
			return
		}
	}
	writeJSONError(w, http.StatusNotFound, "user not found")
}

func (s *Server) handleClusterInfo(w http.ResponseWriter, r *http.Request, _ *sessionClaims, _ *ConsoleUser) {
	writeJSON(w, http.StatusOK, s.backend.ClusterSummary(r.Context()))
}

func (s *Server) handleClusterDetails(w http.ResponseWriter, r *http.Request, _ *sessionClaims, _ *ConsoleUser) {
	writeJSON(w, http.StatusOK, s.backend.ClusterDetails(r.Context()))
}

func (s *Server) handleBucketDetails(w http.ResponseWriter, r *http.Request, _ *sessionClaims, user *ConsoleUser) {
	bucket := r.PathValue("bucket")
	if !bucketAllowed(user, bucket) {
		writeJSONError(w, http.StatusForbidden, "bucket access denied")
		return
	}
	det, err := s.backend.GetBucketDetail(r.Context(), bucket)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, det)
}

func (s *Server) handleSetBucketPolicy(w http.ResponseWriter, r *http.Request, _ *sessionClaims, user *ConsoleUser) {
	bucket := r.PathValue("bucket")
	var req struct {
		PolicyJSON string `json:"policyJson"`
	}
	if err := decodeJSON(r, &req); err != nil || strings.TrimSpace(req.PolicyJSON) == "" {
		writeJSONError(w, http.StatusBadRequest, "policyJson is required")
		return
	}
	if err := s.backend.SetBucketPolicy(r.Context(), bucket, req.PolicyJSON); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.recordActivity(user.Username, user.Role, r.RemoteAddr, "set-bucket-policy", bucket)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleDeleteBucketPolicy(w http.ResponseWriter, r *http.Request, _ *sessionClaims, user *ConsoleUser) {
	bucket := r.PathValue("bucket")
	if err := s.backend.DeleteBucketPolicy(r.Context(), bucket); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.recordActivity(user.Username, user.Role, r.RemoteAddr, "delete-bucket-policy", bucket)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func bucketAllowed(user *ConsoleUser, bucket string) bool {
	if RoleRank(user.Role) >= RoleRank(RoleAdmin) || len(user.AllowedBuckets) == 0 {
		return true
	}
	for _, b := range user.AllowedBuckets {
		if b == "*" || b == bucket {
			return true
		}
	}
	return false
}

func (s *Server) handleListBuckets(w http.ResponseWriter, r *http.Request, _ *sessionClaims, user *ConsoleUser) {
	buckets, err := s.backend.ListBuckets(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	filtered := make([]BucketSummary, 0, len(buckets))
	for _, b := range buckets {
		if bucketAllowed(user, b.Name) {
			filtered = append(filtered, b)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"buckets": filtered})
}

func (s *Server) handleCreateBucket(w http.ResponseWriter, r *http.Request, _ *sessionClaims, user *ConsoleUser) {
	var req struct {
		Name string `json:"name"`
	}
	if err := decodeJSON(r, &req); err != nil || strings.TrimSpace(req.Name) == "" {
		writeJSONError(w, http.StatusBadRequest, "bucket name is required")
		return
	}
	if err := s.backend.CreateBucket(r.Context(), strings.TrimSpace(req.Name)); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.recordActivity(user.Username, user.Role, r.RemoteAddr, "create-bucket", strings.TrimSpace(req.Name))
	writeJSON(w, http.StatusCreated, map[string]bool{"ok": true})
}

func (s *Server) handleDeleteBucket(w http.ResponseWriter, r *http.Request, _ *sessionClaims, user *ConsoleUser) {
	bucket := r.PathValue("bucket")
	if err := s.backend.DeleteBucket(r.Context(), bucket); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.recordActivity(user.Username, user.Role, r.RemoteAddr, "delete-bucket", bucket)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleListObjects(w http.ResponseWriter, r *http.Request, _ *sessionClaims, user *ConsoleUser) {
	bucket := r.PathValue("bucket")
	if !bucketAllowed(user, bucket) {
		writeJSONError(w, http.StatusForbidden, "bucket access denied")
		return
	}
	prefix := r.URL.Query().Get("prefix")
	res, err := s.backend.ListObjects(r.Context(), bucket, prefix, 1000)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) checkConsoleRWAllowed(ctx context.Context, r *http.Request, action, bucket, object, username string) bool {
	rules, err := s.backend.ListRWRules(ctx)
	if err != nil {
		return true
	}
	dec, _ := rwrules.Evaluate(rules, rwrules.EvalInput{
		Action:    action,
		Bucket:    bucket,
		Object:    object,
		Principal: username,
		IsOwner:   true, // console admin/sudo acts with owner privileges unless EnforceOnOwner is set
		SourceIP:  r.RemoteAddr,
		UserAgent: r.Header.Get("User-Agent"),
	})
	return dec != rwrules.DecisionDeny
}

func (s *Server) handleCreateFolder(w http.ResponseWriter, r *http.Request, _ *sessionClaims, user *ConsoleUser) {
	bucket := r.PathValue("bucket")
	if !bucketAllowed(user, bucket) {
		writeJSONError(w, http.StatusForbidden, "bucket access denied")
		return
	}
	var req struct {
		Prefix string `json:"prefix"`
	}
	if err := decodeJSON(r, &req); err != nil || strings.TrimSpace(req.Prefix) == "" {
		writeJSONError(w, http.StatusBadRequest, "folder prefix is required")
		return
	}
	cleanPrefix := strings.TrimPrefix(strings.TrimSpace(req.Prefix), "/")
	if !strings.HasSuffix(cleanPrefix, "/") {
		cleanPrefix += "/"
	}
	if !s.checkConsoleRWAllowed(r.Context(), r, "s3:PutObject", bucket, cleanPrefix, user.Username) {
		writeJSONError(w, http.StatusForbidden, "blocked by custom R/W rule")
		return
	}
	if err := s.backend.CreateFolder(r.Context(), bucket, req.Prefix); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.recordActivity(user.Username, user.Role, r.RemoteAddr, "create-folder", bucket+"/"+cleanPrefix)
	writeJSON(w, http.StatusCreated, map[string]bool{"ok": true})
}

func (s *Server) handleUploadObject(w http.ResponseWriter, r *http.Request, _ *sessionClaims, user *ConsoleUser) {
	bucket := r.PathValue("bucket")
	if !bucketAllowed(user, bucket) {
		writeJSONError(w, http.StatusForbidden, "bucket access denied")
		return
	}
	if err := r.ParseMultipartForm(64 << 20); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid multipart upload: "+err.Error())
		return
	}
	file, hdr, err := r.FormFile("file")
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "missing file field")
		return
	}
	defer file.Close()

	prefix := strings.TrimPrefix(r.FormValue("prefix"), "/")
	if prefix != "" && !strings.HasSuffix(prefix, "/") {
		prefix += "/"
	}
	key := prefix + path.Base(hdr.Filename)
	if !s.checkConsoleRWAllowed(r.Context(), r, "s3:PutObject", bucket, key, user.Username) {
		writeJSONError(w, http.StatusForbidden, "blocked by custom R/W rule")
		return
	}
	ct := hdr.Header.Get("Content-Type")
	if ct == "" {
		ct = "application/octet-stream"
	}
	if err := s.backend.PutObject(r.Context(), bucket, key, file, hdr.Size, ct); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.recordActivity(user.Username, user.Role, r.RemoteAddr, "upload-object", bucket+"/"+key)
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "key": key})
}

func (s *Server) handleDownloadObject(w http.ResponseWriter, r *http.Request, _ *sessionClaims, user *ConsoleUser) {
	bucket := r.PathValue("bucket")
	if !bucketAllowed(user, bucket) {
		writeJSONError(w, http.StatusForbidden, "bucket access denied")
		return
	}
	key := r.URL.Query().Get("key")
	if key == "" {
		writeJSONError(w, http.StatusBadRequest, "key is required")
		return
	}
	rc, size, ct, err := s.backend.GetObject(r.Context(), bucket, key)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, err.Error())
		return
	}
	defer rc.Close()

	if ct == "" {
		ct = "application/octet-stream"
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename*=UTF-8''%s", url.PathEscape(path.Base(key))))
	if size >= 0 {
		w.Header().Set("Content-Length", fmt.Sprintf("%d", size))
	}
	_, _ = io.Copy(w, rc)
}

func (s *Server) handleDeleteObject(w http.ResponseWriter, r *http.Request, _ *sessionClaims, user *ConsoleUser) {
	bucket := r.PathValue("bucket")
	if !bucketAllowed(user, bucket) {
		writeJSONError(w, http.StatusForbidden, "bucket access denied")
		return
	}
	key := r.URL.Query().Get("key")
	if key == "" {
		writeJSONError(w, http.StatusBadRequest, "key is required")
		return
	}
	if err := s.backend.DeleteObject(r.Context(), bucket, key); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.recordActivity(user.Username, user.Role, r.RemoteAddr, "delete-object", bucket+"/"+key)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleListMinIOUsers(w http.ResponseWriter, r *http.Request, _ *sessionClaims, _ *ConsoleUser) {
	users, err := s.backend.ListMinIOUsers(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": users})
}

func (s *Server) handleCreateMinIOUser(w http.ResponseWriter, r *http.Request, _ *sessionClaims, _ *ConsoleUser) {
	var req struct {
		AccessKey string `json:"accessKey"`
		SecretKey string `json:"secretKey"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if err := s.backend.CreateMinIOUser(r.Context(), req.AccessKey, req.SecretKey); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]bool{"ok": true})
}

func (s *Server) handleSetMinIOUserStatus(w http.ResponseWriter, r *http.Request, _ *sessionClaims, actor *ConsoleUser) {
	accessKey := strings.TrimSpace(r.PathValue("accessKey"))
	if accessKey == "" {
		writeJSONError(w, http.StatusBadRequest, "accessKey is required")
		return
	}
	var req struct {
		Enabled *bool  `json:"enabled"`
		Status  string `json:"status"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	var enabled bool
	switch {
	case req.Enabled != nil:
		enabled = *req.Enabled
	case strings.EqualFold(req.Status, "enabled") || strings.EqualFold(req.Status, "on"):
		enabled = true
	case strings.EqualFold(req.Status, "disabled") || strings.EqualFold(req.Status, "off"):
		enabled = false
	default:
		writeJSONError(w, http.StatusBadRequest, "enabled boolean or status is required")
		return
	}
	if err := s.backend.SetMinIOUserStatus(r.Context(), accessKey, enabled); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	action := "disable-minio-user"
	if enabled {
		action = "enable-minio-user"
	}
	s.recordActivity(actor.Username, actor.Role, r.RemoteAddr, action, accessKey)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "enabled": enabled})
}

func (s *Server) handleDeleteMinIOUser(w http.ResponseWriter, r *http.Request, _ *sessionClaims, _ *ConsoleUser) {
	accessKey := r.PathValue("accessKey")
	if err := s.backend.DeleteMinIOUser(r.Context(), accessKey); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleListServiceAccounts(w http.ResponseWriter, r *http.Request, _ *sessionClaims, _ *ConsoleUser) {
	accessKey := r.PathValue("accessKey")
	items, err := s.backend.ListServiceAccounts(r.Context(), accessKey)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"credentials": items})
}

func (s *Server) handleCreateServiceAccount(w http.ResponseWriter, r *http.Request, _ *sessionClaims, _ *ConsoleUser) {
	accessKey := r.PathValue("accessKey")
	var req struct {
		Name        string `json:"name"`
		Description string `json:"description"`
	}
	_ = decodeJSON(r, &req)
	cred, err := s.backend.CreateServiceAccount(r.Context(), accessKey, req.Name, req.Description)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, cred)
}

func (s *Server) handleDeleteServiceAccount(w http.ResponseWriter, r *http.Request, _ *sessionClaims, _ *ConsoleUser) {
	accessKey := r.PathValue("accessKey")
	if err := s.backend.DeleteServiceAccount(r.Context(), accessKey); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleListAllAccessKeys(w http.ResponseWriter, r *http.Request, _ *sessionClaims, _ *ConsoleUser) {
	res, err := s.backend.ListAllAccessKeys(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleMonitoring(w http.ResponseWriter, r *http.Request, _ *sessionClaims, _ *ConsoleUser) {
	det := s.backend.ClusterDetails(r.Context())
	logs, _ := s.backend.GetServerLogs(r.Context(), 50)
	s.actMu.Lock()
	act := append([]ConsoleActivityEntry(nil), s.activity...)
	s.actMu.Unlock()
	writeJSON(w, http.StatusOK, MonitoringInfo{
		Goroutines:      runtime.NumGoroutine(),
		Nodes:           det.Nodes,
		ServerLogs:      logs,
		ConsoleActivity: act,
	})
}

func (s *Server) handleListPolicies(w http.ResponseWriter, r *http.Request, _ *sessionClaims, _ *ConsoleUser) {
	policies, err := s.backend.ListPolicies(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"policies": policies})
}

func (s *Server) handleSavePolicy(w http.ResponseWriter, r *http.Request, _ *sessionClaims, _ *ConsoleUser) {
	var req struct {
		Name       string            `json:"name"`
		PolicyJSON string            `json:"policyJson"`
		PlainRules []PlainPolicyRule `json:"plainRules"`
	}
	if err := decodeJSON(r, &req); err != nil || strings.TrimSpace(req.Name) == "" {
		writeJSONError(w, http.StatusBadRequest, "policy name is required")
		return
	}
	policyJSON := strings.TrimSpace(req.PolicyJSON)
	if policyJSON == "" && len(req.PlainRules) > 0 {
		built, err := BuildPolicyJSONFromPlain(req.PlainRules)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		policyJSON = built
	}
	if err := s.backend.SavePolicy(r.Context(), strings.TrimSpace(req.Name), policyJSON); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleDeletePolicy(w http.ResponseWriter, r *http.Request, _ *sessionClaims, _ *ConsoleUser) {
	name := r.PathValue("name")
	if err := s.backend.DeletePolicy(r.Context(), name); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleExplainOrBuildPolicy(w http.ResponseWriter, r *http.Request, _ *sessionClaims, _ *ConsoleUser) {
	var req struct {
		PolicyJSON string            `json:"policyJson"`
		PlainRules []PlainPolicyRule `json:"plainRules"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if strings.TrimSpace(req.PolicyJSON) != "" {
		rules, err := ExplainPolicyJSON(req.PolicyJSON)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"plainRules": rules})
		return
	}
	built, err := BuildPolicyJSONFromPlain(req.PlainRules)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	rules, _ := ExplainPolicyJSON(built)
	writeJSON(w, http.StatusOK, map[string]any{"policyJson": built, "plainRules": rules})
}

func (s *Server) handleAttachPolicy(w http.ResponseWriter, r *http.Request, _ *sessionClaims, _ *ConsoleUser) {
	var req struct {
		AccessKey  string `json:"accessKey"`
		PolicyName string `json:"policyName"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if err := s.backend.AttachPolicyToUser(r.Context(), req.AccessKey, req.PolicyName); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleListRWRules(w http.ResponseWriter, r *http.Request, _ *sessionClaims, _ *ConsoleUser) {
	rules, err := s.backend.ListRWRules(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	type ruleView struct {
		rwrules.Rule
		PlainSummary string `json:"plainSummary"`
	}
	out := make([]ruleView, 0, len(rules))
	for _, rl := range rules {
		out = append(out, ruleView{Rule: rl, PlainSummary: rl.PlainSummary()})
	}
	writeJSON(w, http.StatusOK, map[string]any{"rules": out})
}

func (s *Server) handleSaveRWRule(w http.ResponseWriter, r *http.Request, _ *sessionClaims, user *ConsoleUser) {
	var req rwrules.Rule
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" || len(req.Operations) == 0 {
		writeJSONError(w, http.StatusBadRequest, "rule name and at least one operation are required")
		return
	}
	if req.Effect != rwrules.EffectAllow && req.Effect != rwrules.EffectDeny {
		writeJSONError(w, http.StatusBadRequest, "effect must be allow or deny")
		return
	}
	if req.KeyRegex != "" {
		if _, err := regexp.Compile(req.KeyRegex); err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid keyRegex: "+err.Error())
			return
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	rules, err := s.backend.ListRWRules(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	now := time.Now().UTC()
	if req.ID == "" {
		req.ID = randomHex(6)
		req.CreatedAt = now
	}
	req.UpdatedAt = now
	updated := false
	for i := range rules {
		if rules[i].ID == req.ID {
			req.CreatedAt = rules[i].CreatedAt
			rules[i] = req
			updated = true
			break
		}
	}
	if !updated {
		rules = append(rules, req)
	}
	if err := s.backend.SaveRWRules(r.Context(), rules); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.recordActivity(user.Username, user.Role, r.RemoteAddr, "save-rw-rule", req.Name)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": req.ID})
}

func (s *Server) handleDeleteRWRule(w http.ResponseWriter, r *http.Request, _ *sessionClaims, _ *ConsoleUser) {
	id := r.PathValue("id")
	s.mu.Lock()
	defer s.mu.Unlock()
	rules, err := s.backend.ListRWRules(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	next := make([]rwrules.Rule, 0, len(rules))
	found := false
	for _, rl := range rules {
		if rl.ID == id {
			found = true
			continue
		}
		next = append(next, rl)
	}
	if !found {
		writeJSONError(w, http.StatusNotFound, "rule not found")
		return
	}
	if err := s.backend.SaveRWRules(r.Context(), next); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleListConsoleUsers(w http.ResponseWriter, r *http.Request, _ *sessionClaims, _ *ConsoleUser) {
	store, err := s.ensureConsoleStore(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	users := make([]ConsoleUser, len(store.Users))
	for i, u := range store.Users {
		u.PasswordHash = ""
		users[i] = u
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": users})
}

func (s *Server) handleCreateConsoleUser(w http.ResponseWriter, r *http.Request, _ *sessionClaims, _ *ConsoleUser) {
	var req struct {
		Username       string   `json:"username"`
		Password       string   `json:"password"`
		Role           Role     `json:"role"`
		AllowedBuckets []string `json:"allowedBuckets"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if req.Username == "" || !ValidRole(req.Role) {
		writeJSONError(w, http.StatusBadRequest, "valid username and role (sudo|admin|standard-user) are required")
		return
	}
	hash, err := hashPassword(req.Password)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	store, err := s.ensureConsoleStore(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	for _, u := range store.Users {
		if u.Username == req.Username {
			writeJSONError(w, http.StatusConflict, "console user already exists")
			return
		}
	}
	now := time.Now().UTC()
	store.Users = append(store.Users, ConsoleUser{
		Username:       req.Username,
		PasswordHash:   hash,
		Role:           req.Role,
		Enabled:        true,
		AllowedBuckets: req.AllowedBuckets,
		CreatedAt:      now,
		UpdatedAt:      now,
	})
	if err := s.backend.SaveConsoleUsers(r.Context(), store); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]bool{"ok": true})
}

func (s *Server) handleUpdateConsoleUser(w http.ResponseWriter, r *http.Request, _ *sessionClaims, _ *ConsoleUser) {
	username := r.PathValue("username")
	var req struct {
		Role           *Role    `json:"role"`
		Enabled        *bool    `json:"enabled"`
		Password       string   `json:"password"`
		AllowedBuckets []string `json:"allowedBuckets"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	store, err := s.backend.LoadConsoleUsers(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}

	idx := -1
	enabledSudoCount := 0
	for i := range store.Users {
		if store.Users[i].Username == username {
			idx = i
		}
		if store.Users[i].Role == RoleSudo && store.Users[i].Enabled {
			enabledSudoCount++
		}
	}
	if idx == -1 {
		writeJSONError(w, http.StatusNotFound, "console user not found")
		return
	}

	target := store.Users[idx]
	wasEnabledSudo := target.Role == RoleSudo && target.Enabled
	if req.Role != nil {
		if !ValidRole(*req.Role) {
			writeJSONError(w, http.StatusBadRequest, "invalid role")
			return
		}
		target.Role = *req.Role
	}
	if req.Enabled != nil {
		target.Enabled = *req.Enabled
	}
	if wasEnabledSudo && (target.Role != RoleSudo || !target.Enabled) && enabledSudoCount <= 1 {
		writeJSONError(w, http.StatusBadRequest, "cannot disable or demote the last active sudo user")
		return
	}
	if req.Password != "" {
		hash, err := hashPassword(req.Password)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		target.PasswordHash = hash
	}
	if req.AllowedBuckets != nil {
		target.AllowedBuckets = req.AllowedBuckets
	}
	target.UpdatedAt = time.Now().UTC()
	store.Users[idx] = target

	if err := s.backend.SaveConsoleUsers(r.Context(), store); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleDeleteConsoleUser(w http.ResponseWriter, r *http.Request, _ *sessionClaims, current *ConsoleUser) {
	username := r.PathValue("username")
	if username == current.Username {
		writeJSONError(w, http.StatusBadRequest, "cannot delete your own active session account")
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	store, err := s.backend.LoadConsoleUsers(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}

	enabledSudoCount := 0
	for _, u := range store.Users {
		if u.Role == RoleSudo && u.Enabled {
			enabledSudoCount++
		}
	}

	next := make([]ConsoleUser, 0, len(store.Users))
	found := false
	for _, u := range store.Users {
		if u.Username == username {
			found = true
			if u.Role == RoleSudo && u.Enabled && enabledSudoCount <= 1 {
				writeJSONError(w, http.StatusBadRequest, "cannot delete the last active sudo user")
				return
			}
			continue
		}
		next = append(next, u)
	}
	if !found {
		writeJSONError(w, http.StatusNotFound, "console user not found")
		return
	}
	store.Users = next
	if err := s.backend.SaveConsoleUsers(r.Context(), store); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func decodeJSON(r *http.Request, dst any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, 2<<20))
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("unexpected trailing JSON")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
