package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/minio/minio/internal/auth"
	"github.com/minio/minio/internal/handlers"
	"github.com/minio/minio/internal/rwrules"
	"github.com/minio/pkg/v3/policy"
)

const rwRulesConfigFile = "config/rw-rules.json"

var globalRWRules = &rwRulesSys{}

type rwRulesSys struct {
	mu         sync.RWMutex
	rules      []rwrules.Rule
	lastLoaded time.Time
}

func (s *rwRulesSys) getRules(ctx context.Context) []rwrules.Rule {
	s.mu.RLock()
	fresh := time.Since(s.lastLoaded) < 5*time.Second
	rules := s.rules
	s.mu.RUnlock()
	if fresh {
		return rules
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if time.Since(s.lastLoaded) < 5*time.Second {
		return s.rules
	}

	objAPI := newObjectLayerFn()
	if objAPI == nil {
		return s.rules
	}
	raw, err := readConfig(ctx, objAPI, rwRulesConfigFile)
	if err != nil {
		if errors.Is(err, errConfigNotFound) {
			s.rules = nil
			s.lastLoaded = time.Now()
		}
		return s.rules
	}
	var store rwrules.Store
	if err := json.Unmarshal(raw, &store); err == nil {
		s.rules = store.Rules
		s.lastLoaded = time.Now()
	}
	return s.rules
}

func (s *rwRulesSys) saveRules(ctx context.Context, rules []rwrules.Rule) error {
	objAPI := newObjectLayerFn()
	if objAPI == nil {
		return errServerNotInitialized
	}
	store := rwrules.Store{
		Version: 1,
		Rules:   rules,
	}
	raw, err := json.MarshalIndent(store, "", "  ")
	if err != nil {
		return err
	}
	if err := saveConfig(ctx, objAPI, rwRulesConfigFile, raw); err != nil {
		return err
	}
	s.mu.Lock()
	s.rules = append([]rwrules.Rule(nil), rules...)
	s.lastLoaded = time.Now()
	s.mu.Unlock()
	return nil
}

// checkRWRulesAndBucketDeny enforces custom R/W rules and explicit bucket policy Deny statements
// across all S3 authorization paths (anonymous, signed, presigned, multipart, and POST policy).
func checkRWRulesAndBucketDeny(ctx context.Context, r *http.Request, action policy.Action, bucket, object string, cred auth.Credentials, owner bool) (rwrules.Decision, APIErrorCode) {
	if bucket == "" {
		return rwrules.DecisionNoMatch, ErrNone
	}

	clientIP := handlers.GetSourceIP(r)
	rules := globalRWRules.getRules(ctx)
	dec, _ := rwrules.Evaluate(rules, rwrules.EvalInput{
		Action:    string(action),
		Bucket:    bucket,
		Object:    object,
		Principal: cred.AccessKey,
		IsOwner:   owner,
		SourceIP:  clientIP,
		UserAgent: r.Header.Get("User-Agent"),
	})
	if dec == rwrules.DecisionDeny {
		return rwrules.DecisionDeny, ErrAccessDenied
	}

	// Enforce explicit Bucket Policy Deny statements on authenticated non-owner requests as well,
	// closing the upstream MinIO gap where Bucket Policy was only evaluated for anonymous callers.
	if cred.AccessKey != "" && !owner && globalPolicySys != nil {
		if globalPolicySys.IsExplicitlyDenied(policy.BucketPolicyArgs{
			AccountName:     cred.AccessKey,
			Groups:          cred.Groups,
			Action:          action,
			BucketName:      bucket,
			ConditionValues: getConditionValues(r, "", cred),
			IsOwner:         false,
			ObjectName:      object,
		}) {
			return rwrules.DecisionDeny, ErrAccessDenied
		}
	}

	return dec, ErrNone
}
