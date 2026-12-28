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
	"github.com/minio/madmin-go/v3/logger/log"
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
	secretOnce    sync.Once
	secret        []byte
	cacheMu       sync.Mutex
	cachedDet     *adminconsole.ClusterDetails
	cachedDetAt   time.Time
	cachedUsage   DataUsageInfo
	cachedUsageAt time.Time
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

func (b *minioConsoleBackend) loadUsageCached(ctx context.Context, objAPI ObjectLayer) DataUsageInfo {
	b.cacheMu.Lock()
	if time.Since(b.cachedUsageAt) < 15*time.Second {
		u := b.cachedUsage
		b.cacheMu.Unlock()
		return u
	}
	b.cacheMu.Unlock()

	tCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	usage, err := loadDataUsageFromBackend(tCtx, objAPI)
	if err == nil {
		b.cacheMu.Lock()
		b.cachedUsage = usage
		b.cachedUsageAt = time.Now()
		b.cacheMu.Unlock()
		return usage
	}
	b.cacheMu.Lock()
	defer b.cacheMu.Unlock()
	return b.cachedUsage
}

func (b *minioConsoleBackend) ClusterDetails(ctx context.Context) adminconsole.ClusterDetails {
	b.cacheMu.Lock()
	if b.cachedDet != nil && time.Since(b.cachedDetAt) < 15*time.Second {
		det := *b.cachedDet
		b.cacheMu.Unlock()
		det.Summary = b.ClusterSummary(ctx)
		return det
	}
	b.cacheMu.Unlock()

	det := adminconsole.ClusterDetails{
		Summary: b.ClusterSummary(ctx),
	}
	objAPI := newObjectLayerFn()
	if objAPI == nil {
		return det
	}

	// Query local and peer node properties directly with a dedicated timeout,
	// avoiding slow LDAP/logger/lambda/dataUsage overhead in getServerInfo.
	peerCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	local := getLocalServerProperty(globalEndpoints, nil, false)
	var servers []madmin.ServerProperties
	if globalNotificationSys != nil {
		servers = globalNotificationSys.ServerInfo(peerCtx, false)
	}
	servers = append(servers, local)
	sort.Slice(servers, func(i, j int) bool {
		return servers[i].Endpoint < servers[j].Endpoint
	})

	for _, srv := range servers {
		node := adminconsole.NodeDetail{
			Endpoint: srv.Endpoint,
			State:    srv.State,
			Version:  srv.Version,
			Uptime:   srv.Uptime,
			IsLeader: srv.IsLeader,
			NumCPU:   srv.NumCPU,
			MemAlloc: srv.MemStats.Alloc,
			Network:  srv.Network,
		}
		for _, d := range srv.Disks {
			node.DrivesTotal++
			if strings.EqualFold(d.State, "ok") {
				node.DrivesOK++
				det.OnlineDrives++
			} else {
				det.OfflineDrives++
			}
			det.TotalCapacity += d.TotalSpace
			det.UsedCapacity += d.UsedSpace
			node.Drives = append(node.Drives, adminconsole.DriveDetail{
				Path:       d.DrivePath,
				State:      d.State,
				UsedSpace:  d.UsedSpace,
				TotalSpace: d.TotalSpace,
				PoolIndex:  d.PoolIndex,
				SetIndex:   d.SetIndex,
			})
		}
		det.Nodes = append(det.Nodes, node)
	}

	usage := b.loadUsageCached(ctx, objAPI)
	det.ObjectsCount = usage.ObjectsTotalCount
	det.VersionsCount = usage.VersionsTotalCount
	det.DeleteMarkers = usage.DeleteMarkersTotalCount

	b.cacheMu.Lock()
	copyDet := det
	b.cachedDet = &copyDet
	b.cachedDetAt = time.Now()
	b.cacheMu.Unlock()
	return det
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
	usage := b.loadUsageCached(ctx, objAPI)
	out := make([]adminconsole.BucketSummary, 0, len(buckets))
	for _, bkt := range buckets {
		item := adminconsole.BucketSummary{
			Name:       bkt.Name,
			Created:    bkt.Created,
			Versioning: "Off",
		}
		if bu, ok := usage.BucketsUsage[bkt.Name]; ok {
			item.ObjectsCount = bu.ObjectsCount
			item.Size = bu.Size
		}
		if globalBucketMetadataSys != nil {
			if vc, _, err := globalBucketMetadataSys.GetVersioningConfig(bkt.Name); err == nil && vc != nil && vc.Status != "" {
				item.Versioning = string(vc.Status)
			}
			if bp, _, err := globalBucketMetadataSys.GetPolicyConfig(bkt.Name); err == nil && bp != nil && !bp.IsEmpty() {
				item.HasPolicy = true
			}
		}
		out = append(out, item)
	}
	return out, nil
}

func (b *minioConsoleBackend) GetBucketDetail(ctx context.Context, bucket string) (*adminconsole.BucketDetail, error) {
	objAPI := newObjectLayerFn()
	if objAPI == nil {
		return nil, errServerNotInitialized
	}
	info, err := objAPI.GetBucketInfo(ctx, bucket, BucketOptions{})
	if err != nil {
		return nil, err
	}
	det := &adminconsole.BucketDetail{
		Name:       info.Name,
		Created:    info.Created,
		Versioning: "Off",
	}
	usage := b.loadUsageCached(ctx, objAPI)
	if bu, ok := usage.BucketsUsage[bucket]; ok {
		det.Size = bu.Size
		det.ObjectsCount = bu.ObjectsCount
		det.VersionsCount = bu.VersionsCount
		det.DeleteMarkers = bu.DeleteMarkersCount
	}
	if globalBucketMetadataSys != nil {
		if vc, _, err := globalBucketMetadataSys.GetVersioningConfig(bucket); err == nil && vc != nil && vc.Status != "" {
			det.Versioning = string(vc.Status)
		}
		if ol, _, err := globalBucketMetadataSys.GetObjectLockConfig(bucket); err == nil && ol != nil {
			det.ObjectLock = true
		}
		if q, _, err := globalBucketMetadataSys.GetQuotaConfig(ctx, bucket); err == nil && q != nil {
			det.QuotaBytes = q.Quota
		}
		if bp, _, err := globalBucketMetadataSys.GetPolicyConfig(bucket); err == nil && bp != nil && !bp.IsEmpty() {
			if raw, err := json.MarshalIndent(bp, "", "  "); err == nil {
				det.PolicyJSON = string(raw)
				det.PlainRules, _ = adminconsole.ExplainPolicyJSON(det.PolicyJSON)
			}
		}
	}
	for _, rl := range globalRWRules.getRules(ctx) {
		if rl.Enabled && (rl.Bucket == "" || rl.Bucket == "*" || rl.Bucket == bucket) {
			det.MatchingRWRules = append(det.MatchingRWRules, rl.PlainSummary())
		}
	}
	det.PolicySummary = adminconsole.SummarizeBucketPolicy(bucket, det.PlainRules, det.MatchingRWRules)
	return det, nil
}

func (b *minioConsoleBackend) SetBucketPolicy(ctx context.Context, bucket, policyJSON string) error {
	if globalBucketMetadataSys == nil {
		return errServerNotInitialized
	}
	bp, err := policy.ParseBucketPolicyConfig(strings.NewReader(policyJSON), bucket)
	if err != nil {
		return err
	}
	data, err := json.Marshal(bp)
	if err != nil {
		return err
	}
	_, err = globalBucketMetadataSys.Update(ctx, bucket, bucketPolicyConfig, data)
	return err
}

func (b *minioConsoleBackend) DeleteBucketPolicy(ctx context.Context, bucket string) error {
	if globalBucketMetadataSys == nil {
		return errServerNotInitialized
	}
	_, err := globalBucketMetadataSys.Delete(ctx, bucket, bucketPolicyConfig)
	return err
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
	if !strings.HasSuffix(key, "/") {
		_, err := objAPI.DeleteObject(ctx, bucket, key, ObjectOptions{})
		return err
	}

	// Folder prefix deletion: delete all objects under the prefix and any folder marker.
	deletedAny := false
	marker := ""
	for {
		res, err := objAPI.ListObjects(ctx, bucket, key, marker, "", 1000)
		if err != nil {
			return err
		}
		for _, obj := range res.Objects {
			if _, derr := objAPI.DeleteObject(ctx, bucket, obj.Name, ObjectOptions{}); derr != nil {
				return derr
			}
			deletedAny = true
		}
		if !res.IsTruncated || res.NextMarker == "" {
			break
		}
		marker = res.NextMarker
	}
	if _, err := objAPI.DeleteObject(ctx, bucket, key, ObjectOptions{}); err == nil {
		deletedAny = true
	}
	// Remove empty/ghost directory prefixes across erasure drives.
	if err := func() error {
		_, derr := objAPI.DeleteObject(ctx, bucket, key, ObjectOptions{DeletePrefix: true})
		return derr
	}(); err == nil {
		deletedAny = true
	} else if !deletedAny {
		return err
	}
	return nil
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
	accessKey = strings.TrimSpace(accessKey)
	if accessKey == "" {
		return errors.New("access key is required")
	}
	if accessKey == globalActiveCred.AccessKey {
		return errors.New("cannot enable or disable the root user")
	}
	status := madmin.AccountDisabled
	if enabled {
		status = madmin.AccountEnabled
	}
	updatedAt, err := globalIAMSys.SetUserStatus(ctx, accessKey, status)
	if err != nil {
		return err
	}
	replLogIf(ctx, globalSiteReplicationSys.IAMChangeHook(ctx, madmin.SRIAMItem{
		Type: madmin.SRIAMItemIAMUser,
		IAMUser: &madmin.SRIAMUser{
			AccessKey:   accessKey,
			IsDeleteReq: false,
			UserReq: &madmin.AddOrUpdateUserReq{
				Status: status,
			},
		},
		UpdatedAt: updatedAt,
	}))
	return nil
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

func (b *minioConsoleBackend) ListAllAccessKeys(ctx context.Context) (*adminconsole.AllAccessKeysSummary, error) {
	if globalIAMSys == nil || !globalIAMSys.Initialized() {
		return nil, errors.New("IAM subsystem not initialized")
	}
	creds, err := globalIAMSys.ListAllAccessKeys(ctx)
	if err != nil {
		return nil, err
	}
	out := &adminconsole.AllAccessKeysSummary{
		RootAccessKey: globalActiveCred.AccessKey,
	}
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
		out.ServiceAccounts = append(out.ServiceAccounts, item)
	}
	return out, nil
}

func (b *minioConsoleBackend) GetServerLogs(ctx context.Context, limit int) ([]adminconsole.ServerLogEntry, error) {
	if globalConsoleSys == nil {
		return nil, nil
	}
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	subCtx, cancel := context.WithTimeout(ctx, 150*time.Millisecond)
	defer cancel()
	logCh := make(chan log.Info, limit+16)
	if err := globalConsoleSys.Subscribe(logCh, subCtx.Done(), "", limit, madmin.LogMaskAll, nil); err != nil {
		return nil, err
	}
	entries := make([]adminconsole.ServerLogEntry, 0, limit)
	for {
		select {
		case li, ok := <-logCh:
			if !ok {
				return entries, nil
			}
			msg := strings.TrimSpace(li.Message)
			if msg == "" {
				msg = strings.TrimSpace(li.Entry.Message)
			}
			if msg == "" && li.Entry.Trace != nil {
				msg = strings.TrimSpace(li.Entry.Trace.Message)
			}
			if msg == "" && li.Entry.API != nil && li.Entry.API.Name != "" {
				msg = li.Entry.API.Name
			}
			if msg == "" {
				continue
			}
			entries = append(entries, adminconsole.ServerLogEntry{
				Time:    li.Time.Format(time.RFC3339),
				Level:   string(li.Level),
				Message: msg,
			})
			if len(entries) >= limit {
				return entries, nil
			}
		case <-subCtx.Done():
			return entries, nil
		}
	}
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
