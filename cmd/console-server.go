package cmd

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"path"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/minio/madmin-go/v3"
	"github.com/minio/minio/internal/adminconsole"
	"github.com/minio/minio/internal/hash"
	"github.com/minio/minio/internal/rwrules"
	"github.com/minio/pkg/v3/policy"
)

const consoleUsersConfigFile = "config/console-users.json"

// consoleServer wraps the custom adminconsole HTTP/HTTPS server lifecycle.
type consoleServer struct {
	httpSrv *http.Server
	tlsOn   bool
}

func (s *consoleServer) Serve() error {
	if s.tlsOn && s.httpSrv.TLSConfig != nil {
		err := s.httpSrv.ListenAndServeTLS("", "")
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
	err := s.httpSrv.ListenAndServe()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func (s *consoleServer) Shutdown() error {
	if s == nil || s.httpSrv == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return s.httpSrv.Shutdown(ctx)
}

func initConsoleServer() (*consoleServer, error) {
	backend := &minioConsoleBackend{}
	srv := adminconsole.NewServer(backend, globalIsTLS)

	addr := net.JoinHostPort(globalMinioConsoleHost, globalMinioConsolePort)
	httpSrv := &http.Server{
		Addr:              addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	if globalIsTLS && globalTLSCerts != nil {
		httpSrv.TLSConfig = &tls.Config{
			MinVersion:     tls.VersionTLS12,
			GetCertificate: globalTLSCerts.GetCertificate,
		}
	}

	return &consoleServer{
		httpSrv: httpSrv,
		tlsOn:   globalIsTLS,
	}, nil
}

type minioConsoleBackend struct {
	secretOnce sync.Once
	secret     []byte
}

func (b *minioConsoleBackend) SessionSecret() []byte {
	b.secretOnce.Do(func() {
		if id := globalDeploymentID(); id != "" {
			// Derive deterministic cluster-wide secret so sessions survive across nodes.
			sum := sha256.Sum256([]byte("yvcruz-console-session:" + id + ":" + globalActiveCred.SecretKey))
			b.secret = sum[:]
			return
		}
		buf := make([]byte, 32)
		_, _ = rand.Read(buf)
		b.secret = buf
	})
	return b.secret
}

func (b *minioConsoleBackend) ClusterSummary(ctx context.Context) adminconsole.ClusterSummary {
	objAPI := newObjectLayerFn()
	bucketCount := 0
	if objAPI != nil {
		if buckets, err := objAPI.ListBuckets(ctx, BucketOptions{}); err == nil {
			bucketCount = len(buckets)
		}
	}
	return adminconsole.ClusterSummary{
		ForkVersion:    ForkVersion,
		ForkOrigin:     ForkOrigin,
		ReleaseTag:     ReleaseTag,
		CommitID:       CommitID,
		GoVersion:      runtime.Version(),
		BucketCount:    bucketCount,
		DeploymentID:   globalDeploymentID(),
		ObjectLayerOK:  objAPI != nil,
		IAMInitialized: globalIAMSys != nil && globalIAMSys.Initialized(),
	}
}

func (b *minioConsoleBackend) LoadConsoleUsers(ctx context.Context) (*adminconsole.ConsoleUsersStore, error) {
	objAPI := newObjectLayerFn()
	if objAPI == nil {
		return nil, errServerNotInitialized
	}
	raw, err := readConfig(ctx, objAPI, consoleUsersConfigFile)
	if err != nil {
		if errors.Is(err, errConfigNotFound) {
			return &adminconsole.ConsoleUsersStore{Version: 1}, nil
		}
		return nil, err
	}
	var store adminconsole.ConsoleUsersStore
	if err := json.Unmarshal(raw, &store); err != nil {
		return nil, err
	}
	return &store, nil
}

func (b *minioConsoleBackend) SaveConsoleUsers(ctx context.Context, store *adminconsole.ConsoleUsersStore) error {
	objAPI := newObjectLayerFn()
	if objAPI == nil {
		return errServerNotInitialized
	}
	raw, err := json.MarshalIndent(store, "", "  ")
	if err != nil {
		return err
	}
	return saveConfig(ctx, objAPI, consoleUsersConfigFile, raw)
}

func (b *minioConsoleBackend) ListBuckets(ctx context.Context) ([]adminconsole.BucketSummary, error) {
	objAPI := newObjectLayerFn()
	if objAPI == nil {
		return nil, errServerNotInitialized
	}
	buckets, err := objAPI.ListBuckets(ctx, BucketOptions{})
	if err != nil {
		return nil, err
	}
	out := make([]adminconsole.BucketSummary, 0, len(buckets))
	for _, b := range buckets {
		out = append(out, adminconsole.BucketSummary{Name: b.Name, Created: b.Created})
	}
	return out, nil
}

func (b *minioConsoleBackend) CreateBucket(ctx context.Context, bucket string) error {
	objAPI := newObjectLayerFn()
	if objAPI == nil {
		return errServerNotInitialized
	}
	return objAPI.MakeBucket(ctx, bucket, MakeBucketOptions{})
}

func (b *minioConsoleBackend) DeleteBucket(ctx context.Context, bucket string) error {
	objAPI := newObjectLayerFn()
	if objAPI == nil {
		return errServerNotInitialized
	}
	return objAPI.DeleteBucket(ctx, bucket, DeleteBucketOptions{})
}

func (b *minioConsoleBackend) ListObjects(ctx context.Context, bucket, prefix string, maxKeys int) (*adminconsole.ListObjectsResult, error) {
	objAPI := newObjectLayerFn()
	if objAPI == nil {
		return nil, errServerNotInitialized
	}
	res, err := objAPI.ListObjects(ctx, bucket, prefix, "", "/", maxKeys)
	if err != nil {
		return nil, err
	}
	entries := make([]adminconsole.ObjectEntry, 0, len(res.Prefixes)+len(res.Objects))
	for _, p := range res.Prefixes {
		name := strings.TrimSuffix(strings.TrimPrefix(p, prefix), "/")
		entries = append(entries, adminconsole.ObjectEntry{
			Key:   p,
			Name:  name,
			IsDir: true,
		})
	}
	for _, obj := range res.Objects {
		if obj.Name == prefix {
			continue
		}
		entries = append(entries, adminconsole.ObjectEntry{
			Key:          obj.Name,
			Name:         path.Base(obj.Name),
			IsDir:        false,
			Size:         obj.Size,
			ETag:         obj.ETag,
			ContentType:  obj.ContentType,
			LastModified: obj.ModTime,
		})
	}
	return &adminconsole.ListObjectsResult{
		Bucket:      bucket,
		Prefix:      prefix,
		Entries:     entries,
		IsTruncated: res.IsTruncated,
	}, nil
}

func (b *minioConsoleBackend) CreateFolder(ctx context.Context, bucket, prefix string) error {
	objAPI := newObjectLayerFn()
	if objAPI == nil {
		return errServerNotInitialized
	}
	clean := strings.TrimPrefix(strings.TrimSpace(prefix), "/")
	if clean == "" {
		return errors.New("empty folder prefix")
	}
	if !strings.HasSuffix(clean, "/") {
		clean += "/"
	}
	hr, err := hash.NewReader(ctx, bytes.NewReader(nil), 0, "", "", 0)
	if err != nil {
		return err
	}
	_, err = objAPI.PutObject(ctx, bucket, clean, NewPutObjReader(hr), ObjectOptions{})
	return err
}

func (b *minioConsoleBackend) PutObject(ctx context.Context, bucket, key string, r io.Reader, size int64, contentType string) error {
	objAPI := newObjectLayerFn()
	if objAPI == nil {
		return errServerNotInitialized
	}
	hr, err := hash.NewReader(ctx, io.LimitReader(r, size), size, "", "", size)
	if err != nil {
		return err
	}
	opts := ObjectOptions{
		UserDefined: map[string]string{"content-type": contentType},
	}
	_, err = objAPI.PutObject(ctx, bucket, key, NewPutObjReader(hr), opts)
	return err
}

func (b *minioConsoleBackend) GetObject(ctx context.Context, bucket, key string) (io.ReadCloser, int64, string, error) {
	objAPI := newObjectLayerFn()
	if objAPI == nil {
		return nil, 0, "", errServerNotInitialized
	}
	gr, err := objAPI.GetObjectNInfo(ctx, bucket, key, nil, http.Header{}, ObjectOptions{})
	if err != nil {
		return nil, 0, "", err
	}
	return gr, gr.ObjInfo.Size, gr.ObjInfo.ContentType, nil
}

func (b *minioConsoleBackend) DeleteObject(ctx context.Context, bucket, key string) error {
	objAPI := newObjectLayerFn()
	if objAPI == nil {
		return errServerNotInitialized
	}
	_, err := objAPI.DeleteObject(ctx, bucket, key, ObjectOptions{})
	return err
}

func (b *minioConsoleBackend) ListMinIOUsers(ctx context.Context) ([]adminconsole.MinIOUserSummary, error) {
	if globalIAMSys == nil || !globalIAMSys.Initialized() {
		return nil, errors.New("IAM subsystem not initialized")
	}
	users, err := globalIAMSys.ListUsers(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]adminconsole.MinIOUserSummary, 0, len(users))
	for ak, u := range users {
		out = append(out, adminconsole.MinIOUserSummary{
			AccessKey:  ak,
			Status:     string(u.Status),
			PolicyName: u.PolicyName,
			MemberOf:   u.MemberOf,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].AccessKey < out[j].AccessKey })
	return out, nil
}

func (b *minioConsoleBackend) CreateMinIOUser(ctx context.Context, accessKey, secretKey string) error {
	if globalIAMSys == nil || !globalIAMSys.Initialized() {
		return errors.New("IAM subsystem not initialized")
	}
	_, err := globalIAMSys.CreateUser(ctx, accessKey, madmin.AddOrUpdateUserReq{
		SecretKey: secretKey,
		Status:    madmin.AccountEnabled,
	})
	return err
}

func (b *minioConsoleBackend) SetMinIOUserStatus(ctx context.Context, accessKey string, enabled bool) error {
	if globalIAMSys == nil || !globalIAMSys.Initialized() {
		return errors.New("IAM subsystem not initialized")
	}
	status := madmin.AccountDisabled
	if enabled {
		status = madmin.AccountEnabled
	}
	_, err := globalIAMSys.SetUserStatus(ctx, accessKey, status)
	return err
}

func (b *minioConsoleBackend) DeleteMinIOUser(ctx context.Context, accessKey string) error {
	if globalIAMSys == nil || !globalIAMSys.Initialized() {
		return errors.New("IAM subsystem not initialized")
	}
	return globalIAMSys.DeleteUser(ctx, accessKey, true)
}

func (b *minioConsoleBackend) ListServiceAccounts(ctx context.Context, parentUser string) ([]adminconsole.ServiceAccountSummary, error) {
	if globalIAMSys == nil || !globalIAMSys.Initialized() {
		return nil, errors.New("IAM subsystem not initialized")
	}
	creds, err := globalIAMSys.ListServiceAccounts(ctx, parentUser)
	if err != nil {
		return nil, err
	}
	out := make([]adminconsole.ServiceAccountSummary, 0, len(creds))
	for _, c := range creds {
		item := adminconsole.ServiceAccountSummary{
			AccessKey:   c.AccessKey,
			ParentUser:  c.ParentUser,
			Name:        c.Name,
			Description: c.Description,
			AccountType: "service-account",
		}
		if !c.Expiration.IsZero() {
			exp := c.Expiration
			item.Expiration = &exp
		}
		out = append(out, item)
	}
	return out, nil
}

func (b *minioConsoleBackend) CreateServiceAccount(ctx context.Context, parentUser, name, description string) (*adminconsole.CreatedCredential, error) {
	if globalIAMSys == nil || !globalIAMSys.Initialized() {
		return nil, errors.New("IAM subsystem not initialized")
	}
	cred, _, err := globalIAMSys.NewServiceAccount(ctx, parentUser, nil, newServiceAccountOpts{
		name:        name,
		description: description,
	})
	if err != nil {
		return nil, err
	}
	return &adminconsole.CreatedCredential{
		AccessKey: cred.AccessKey,
		SecretKey: cred.SecretKey,
	}, nil
}

func (b *minioConsoleBackend) DeleteServiceAccount(ctx context.Context, accessKey string) error {
	if globalIAMSys == nil || !globalIAMSys.Initialized() {
		return errors.New("IAM subsystem not initialized")
	}
	return globalIAMSys.DeleteServiceAccount(ctx, accessKey, true)
}

func (b *minioConsoleBackend) ListPolicies(ctx context.Context) ([]adminconsole.PolicySummary, error) {
	if globalIAMSys == nil || !globalIAMSys.Initialized() {
		return nil, errors.New("IAM subsystem not initialized")
	}
	pols, err := globalIAMSys.ListPolicies(ctx, "")
	if err != nil {
		return nil, err
	}
	out := make([]adminconsole.PolicySummary, 0, len(pols))
	for name, p := range pols {
		raw, _ := json.MarshalIndent(p, "", "  ")
		plain, _ := adminconsole.ExplainPolicyJSON(string(raw))
		out = append(out, adminconsole.PolicySummary{
			Name:       name,
			PolicyJSON: string(raw),
			PlainRules: plain,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (b *minioConsoleBackend) SavePolicy(ctx context.Context, name, policyJSON string) error {
	if globalIAMSys == nil || !globalIAMSys.Initialized() {
		return errors.New("IAM subsystem not initialized")
	}
	p, err := policy.ParseConfig(strings.NewReader(policyJSON))
	if err != nil {
		return err
	}
	_, err = globalIAMSys.SetPolicy(ctx, name, *p)
	return err
}

func (b *minioConsoleBackend) DeletePolicy(ctx context.Context, name string) error {
	if globalIAMSys == nil || !globalIAMSys.Initialized() {
		return errors.New("IAM subsystem not initialized")
	}
	return globalIAMSys.DeletePolicy(ctx, name, true)
}

func (b *minioConsoleBackend) AttachPolicyToUser(ctx context.Context, accessKey, policyName string) error {
	if globalIAMSys == nil || !globalIAMSys.Initialized() {
		return errors.New("IAM subsystem not initialized")
	}
	_, err := globalIAMSys.PolicyDBSet(ctx, accessKey, policyName, regUser, false)
	return err
}

func (b *minioConsoleBackend) ListRWRules(ctx context.Context) ([]rwrules.Rule, error) {
	return globalRWRules.getRules(ctx), nil
}

func (b *minioConsoleBackend) SaveRWRules(ctx context.Context, rules []rwrules.Rule) error {
	return globalRWRules.saveRules(ctx, rules)
}
