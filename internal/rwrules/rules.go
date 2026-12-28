package rwrules

import (
	"fmt"
	"net"
	"path"
	"regexp"
	"strings"
	"time"
)

// Effect defines whether a rule allows or denies matching operations.
type Effect string

const (
	EffectAllow Effect = "allow"
	EffectDeny  Effect = "deny"
)

// Operation groups S3 actions into high-level read/write/delete/list categories.
type Operation string

const (
	OpRead   Operation = "read"
	OpWrite  Operation = "write"
	OpDelete Operation = "delete"
	OpList   Operation = "list"
)

// Rule defines a custom seamless read/write rule.
type Rule struct {
	ID                string      `json:"id"`
	Name              string      `json:"name"`
	Enabled           bool        `json:"enabled"`
	Effect            Effect      `json:"effect"`
	Operations        []Operation `json:"operations"`
	Bucket            string      `json:"bucket"`
	Prefix            string      `json:"prefix"`
	KeyRegex          string      `json:"keyRegex,omitempty"`
	KeyRegexMode      string      `json:"keyRegexMode,omitempty"` // "require" (deny if not matching) or "forbid" (match normally)
	AllowedExtensions []string    `json:"allowedExtensions,omitempty"`
	ExtensionsMode    string      `json:"extensionsMode,omitempty"` // "require" (allow only listed) or "forbid" (deny listed)
	UserAgents        []string    `json:"userAgents,omitempty"`
	UserAgentMode     string      `json:"userAgentMode,omitempty"` // "forbid" (default: match listed) or "require" (match when not listed)
	Principals        []string    `json:"principals,omitempty"`
	SourceCIDRs       []string    `json:"sourceCidrs,omitempty"`
	EnforceOnOwner    bool        `json:"enforceOnOwner"`
	CreatedAt         time.Time   `json:"createdAt"`
	UpdatedAt         time.Time   `json:"updatedAt"`
}

// Store is persisted in cluster metadata (.minio.sys/config/rw-rules.json).
type Store struct {
	Version int    `json:"version"`
	Rules   []Rule `json:"rules"`
}

// EvalInput represents an incoming S3 or console request to evaluate.
type EvalInput struct {
	Action    string
	Bucket    string
	Object    string
	Principal string // empty for anonymous
	IsOwner   bool
	SourceIP  string
	UserAgent string
}

// Decision is the result of evaluating custom R/W rules.
type Decision int

const (
	DecisionNoMatch Decision = iota
	DecisionAllow
	DecisionDeny
)

// MapActionToOperations maps a MinIO/S3 policy.Action string to high-level Operations.
func MapActionToOperations(action string) []Operation {
	switch action {
	case "s3:GetObject", "s3:GetObjectVersion", "s3:GetObjectTagging", "s3:GetObjectVersionTagging",
		"s3:GetObjectRetention", "s3:GetObjectLegalHold", "s3:HeadObject":
		return []Operation{OpRead}
	case "s3:PutObject", "s3:PutObjectTagging", "s3:PutObjectVersionTagging",
		"s3:PutObjectRetention", "s3:PutObjectLegalHold", "s3:PutObjectFanOut",
		"s3:CreateMultipartUpload", "s3:UploadPart", "s3:CompleteMultipartUpload", "s3:CopyObject":
		return []Operation{OpWrite}
	case "s3:DeleteObject", "s3:DeleteObjectVersion", "s3:DeleteObjectTagging",
		"s3:DeleteObjectVersionTagging", "s3:AbortMultipartUpload":
		return []Operation{OpDelete}
	case "s3:ListBucket", "s3:ListBucketVersions", "s3:ListBucketMultipartUploads",
		"s3:ListMultipartUploadParts":
		return []Operation{OpList}
	default:
		if strings.HasPrefix(action, "s3:Put") || strings.Contains(action, "MultipartUpload") {
			return []Operation{OpWrite}
		}
		if strings.HasPrefix(action, "s3:Delete") || strings.HasPrefix(action, "s3:Abort") {
			return []Operation{OpDelete}
		}
		if strings.HasPrefix(action, "s3:Get") {
			return []Operation{OpRead}
		}
		if strings.HasPrefix(action, "s3:List") {
			return []Operation{OpList}
		}
		return nil
	}
}

// PlainSummary returns a human-readable description of the rule.
func (r Rule) PlainSummary() string {
	effect := strings.ToUpper(string(r.Effect))
	if effect == "" {
		effect = "DENY"
	}
	ops := make([]string, 0, len(r.Operations))
	for _, op := range r.Operations {
		ops = append(ops, string(op))
	}
	target := "all buckets"
	if r.Bucket != "" && r.Bucket != "*" {
		if r.Prefix == "" || r.Prefix == "*" {
			target = fmt.Sprintf("bucket '%s'", r.Bucket)
		} else {
			target = fmt.Sprintf("bucket '%s' path '%s'", r.Bucket, r.Prefix)
		}
	}
	who := "all principals"
	if len(r.Principals) > 0 {
		who = "principals [" + strings.Join(r.Principals, ", ") + "]"
	}
	extra := ""
	if len(r.SourceCIDRs) > 0 {
		extra += " from IP [" + strings.Join(r.SourceCIDRs, ", ") + "]"
	}
	if len(r.UserAgents) > 0 {
		if r.UserAgentMode == "require" {
			extra += " when User-Agent is NOT in [" + strings.Join(r.UserAgents, ", ") + "]"
		} else {
			extra += " for User-Agent [" + strings.Join(r.UserAgents, ", ") + "]"
		}
	}
	if len(r.AllowedExtensions) > 0 {
		if r.ExtensionsMode == "require" {
			extra += " when file extension is NOT in [" + strings.Join(r.AllowedExtensions, ", ") + "]"
		} else {
			extra += " for file extensions [" + strings.Join(r.AllowedExtensions, ", ") + "]"
		}
	}
	if r.KeyRegex != "" {
		if r.KeyRegexMode == "require" {
			extra += fmt.Sprintf(" when key does NOT match regex %q", r.KeyRegex)
		} else {
			extra += fmt.Sprintf(" matching regex %q", r.KeyRegex)
		}
	}
	if r.EnforceOnOwner {
		extra += " (enforced on root/owner)"
	}
	return fmt.Sprintf("%s [%s] on %s for %s%s", effect, strings.Join(ops, ", "), target, who, extra)
}

// Evaluate checks all enabled rules. Explicit DENY always takes precedence over ALLOW.
func Evaluate(rules []Rule, in EvalInput) (Decision, string) {
	reqOps := MapActionToOperations(in.Action)
	if len(reqOps) == 0 {
		return DecisionNoMatch, ""
	}

	allowedByRule := ""
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		if !ruleMatches(r, reqOps, in) {
			continue
		}
		if r.Effect == EffectDeny {
			if in.IsOwner && !r.EnforceOnOwner {
				continue
			}
			return DecisionDeny, r.Name
		}
		if r.Effect == EffectAllow && allowedByRule == "" {
			allowedByRule = r.Name
		}
	}
	if allowedByRule != "" {
		return DecisionAllow, allowedByRule
	}
	return DecisionNoMatch, ""
}

func ruleMatches(r Rule, reqOps []Operation, in EvalInput) bool {
	if !opsMatch(r.Operations, reqOps) {
		return false
	}
	if !wildcardMatch(r.Bucket, in.Bucket) {
		return false
	}
	if r.Prefix != "" && r.Prefix != "*" {
		if !prefixMatch(r.Prefix, in.Object) {
			return false
		}
	}
	if !principalMatch(r.Principals, in.Principal) {
		return false
	}
	if len(r.SourceCIDRs) > 0 && !cidrMatch(r.SourceCIDRs, in.SourceIP) {
		return false
	}
	if len(r.UserAgents) > 0 {
		uaMatched := userAgentMatch(r.UserAgents, in.UserAgent)
		if r.UserAgentMode == "require" {
			if uaMatched {
				return false
			}
		} else if !uaMatched {
			return false
		}
	}
	if r.KeyRegex != "" {
		re, err := regexp.Compile(r.KeyRegex)
		if err != nil {
			return false
		}
		target := strings.TrimPrefix(in.Object, "/")
		if p := strings.TrimPrefix(strings.TrimSuffix(r.Prefix, "*"), "/"); p != "" {
			target = strings.TrimPrefix(target, p)
		}
		matched := re.MatchString(target)
		if r.KeyRegexMode == "require" {
			if !matched {
				return true
			}
		} else if !matched {
			return false
		}
	}
	if len(r.AllowedExtensions) > 0 {
		extMatched := extensionMatch(r.AllowedExtensions, in.Object)
		if r.ExtensionsMode == "require" {
			if !extMatched {
				return true
			}
		} else if !extMatched {
			return false
		}
	}
	if r.KeyRegex != "" && r.KeyRegexMode == "require" && len(r.AllowedExtensions) == 0 {
		return false
	}
	if len(r.AllowedExtensions) > 0 && r.ExtensionsMode == "require" && r.KeyRegex == "" {
		return false
	}
	if (r.KeyRegex != "" && r.KeyRegexMode == "require") || (len(r.AllowedExtensions) > 0 && r.ExtensionsMode == "require") {
		return false
	}
	return true
}

func opsMatch(ruleOps, reqOps []Operation) bool {
	for _, ro := range ruleOps {
		for _, q := range reqOps {
			if ro == q {
				return true
			}
		}
	}
	return false
}

func wildcardMatch(pattern, value string) bool {
	if pattern == "" || pattern == "*" {
		return true
	}
	if strings.HasSuffix(pattern, "*") {
		return strings.HasPrefix(value, strings.TrimSuffix(pattern, "*"))
	}
	ok, err := path.Match(pattern, value)
	if err != nil {
		return pattern == value
	}
	return ok
}

func prefixMatch(pattern, object string) bool {
	p := strings.TrimPrefix(pattern, "/")
	obj := strings.TrimPrefix(object, "/")
	if strings.HasSuffix(p, "*") {
		return strings.HasPrefix(obj, strings.TrimSuffix(p, "*"))
	}
	if strings.HasSuffix(p, "/") {
		return strings.HasPrefix(obj, p)
	}
	return obj == p || strings.HasPrefix(obj, p+"/")
}

func principalMatch(principals []string, principal string) bool {
	if len(principals) == 0 {
		return true
	}
	for _, p := range principals {
		if p == "*" {
			return true
		}
		if p == "anonymous" && principal == "" {
			return true
		}
		if p == principal && principal != "" {
			return true
		}
	}
	return false
}

func extensionMatch(allowed []string, object string) bool {
	if strings.HasSuffix(object, "/") || object == "" {
		return false
	}
	ext := strings.ToLower(strings.TrimPrefix(path.Ext(object), "."))
	if ext == "" {
		return false
	}
	for _, a := range allowed {
		if strings.ToLower(strings.TrimPrefix(strings.TrimSpace(a), ".")) == ext {
			return true
		}
	}
	return false
}

func userAgentMatch(patterns []string, ua string) bool {
	lowUA := strings.ToLower(strings.TrimSpace(ua))
	for _, p := range patterns {
		pat := strings.ToLower(strings.TrimSpace(p))
		if pat == "" {
			continue
		}
		if pat == "*" {
			return true
		}
		if strings.Contains(pat, "*") || strings.Contains(pat, "?") {
			if ok, err := path.Match(pat, lowUA); err == nil && ok {
				return true
			}
		}
		if strings.Contains(lowUA, pat) {
			return true
		}
	}
	return false
}

func cidrMatch(cidrs []string, rawIP string) bool {
	host := rawIP
	if h, _, err := net.SplitHostPort(rawIP); err == nil {
		host = h
	}
	ip := net.ParseIP(strings.TrimSpace(host))
	if ip == nil {
		return false
	}
	for _, c := range cidrs {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		if !strings.Contains(c, "/") {
			if target := net.ParseIP(c); target != nil && target.Equal(ip) {
				return true
			}
			continue
		}
		if _, ipNet, err := net.ParseCIDR(c); err == nil && ipNet.Contains(ip) {
			return true
		}
	}
	return false
}
