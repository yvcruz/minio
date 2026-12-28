package adminconsole

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

type rawIAMPolicy struct {
	Version   string            `json:"Version"`
	Statement []rawIAMStatement `json:"Statement"`
}

type rawIAMStatement struct {
	Sid       string `json:"Sid,omitempty"`
	Effect    string `json:"Effect"`
	Principal any    `json:"Principal,omitempty"`
	Action    any    `json:"Action"`
	Resource  any    `json:"Resource"`
	Condition any    `json:"Condition,omitempty"`
}

func toStringSlice(v any) []string {
	switch val := v.(type) {
	case string:
		if val == "" {
			return nil
		}
		return []string{val}
	case []any:
		out := make([]string, 0, len(val))
		for _, item := range val {
			if s, ok := item.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	case []string:
		return val
	default:
		return nil
	}
}

func parseS3Resource(res string) (bucket, prefix string) {
	const arnPrefix = "arn:aws:s3:::"
	trimmed := strings.TrimPrefix(res, arnPrefix)
	if trimmed == "*" || trimmed == "" {
		return "*", ""
	}
	if idx := strings.IndexByte(trimmed, '/'); idx >= 0 {
		return trimmed[:idx], trimmed[idx+1:]
	}
	return trimmed, ""
}

func classifyAccessLevel(actions []string) string {
	has := make(map[string]bool, len(actions))
	for _, a := range actions {
		has[a] = true
	}
	if has["s3:*"] || has["admin:*"] {
		return "admin"
	}
	canRead := has["s3:GetObject"]
	canWrite := has["s3:PutObject"] || has["s3:DeleteObject"]
	canList := has["s3:ListBucket"]

	switch {
	case canRead && canWrite:
		return "readwrite"
	case canRead && !canWrite:
		return "read"
	case canWrite && !canRead:
		return "write"
	case canList && !canRead && !canWrite:
		return "list"
	default:
		return "custom"
	}
}

func explainConditions(cond any) string {
	condMap, ok := cond.(map[string]any)
	if !ok || len(condMap) == 0 {
		return ""
	}
	ops := make([]string, 0, len(condMap))
	for op := range condMap {
		ops = append(ops, op)
	}
	sort.Strings(ops)

	parts := make([]string, 0, len(ops))
	for _, op := range ops {
		fields, ok := condMap[op].(map[string]any)
		if !ok {
			parts = append(parts, op)
			continue
		}
		keys := make([]string, 0, len(fields))
		for k := range fields {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			vals := strings.Join(toStringSlice(fields[k]), ", ")
			switch {
			case strings.EqualFold(op, "IpAddress") && strings.EqualFold(k, "aws:SourceIp"):
				parts = append(parts, fmt.Sprintf("when source IP is in [%s]", vals))
			case strings.EqualFold(op, "NotIpAddress") && strings.EqualFold(k, "aws:SourceIp"):
				parts = append(parts, fmt.Sprintf("when source IP is NOT in [%s]", vals))
			case strings.Contains(strings.ToLower(op), "not"):
				parts = append(parts, fmt.Sprintf("when %s does not match [%s] (%s)", k, vals, op))
			default:
				parts = append(parts, fmt.Sprintf("when %s matches [%s] (%s)", k, vals, op))
			}
		}
	}
	return strings.Join(parts, " and ")
}

func humanActionDesc(level string, actions []string) string {
	switch level {
	case "admin":
		return "all S3 operations (s3:*)"
	case "read":
		return fmt.Sprintf("read access (%s)", strings.Join(actions, ", "))
	case "write":
		return fmt.Sprintf("write/delete access (%s)", strings.Join(actions, ", "))
	case "readwrite":
		return fmt.Sprintf("read & write access (%s)", strings.Join(actions, ", "))
	case "list":
		return "bucket listing (s3:ListBucket)"
	default:
		return strings.Join(actions, ", ")
	}
}

// ExplainPolicyJSON translates MinIO IAM JSON policy into plain-language rules.
func ExplainPolicyJSON(policyJSON string) ([]PlainPolicyRule, error) {
	var doc rawIAMPolicy
	if err := json.Unmarshal([]byte(policyJSON), &doc); err != nil {
		return nil, err
	}
	rules := make([]PlainPolicyRule, 0, len(doc.Statement))
	for idx, st := range doc.Statement {
		actions := toStringSlice(st.Action)
		resources := toStringSlice(st.Resource)
		if len(resources) == 0 {
			resources = []string{"arn:aws:s3:::*"}
		}
		level := classifyAccessLevel(actions)

		// Consolidate resources of the same statement into a single clear target description.
		bucket := "*"
		prefix := ""
		for _, res := range resources {
			b, p := parseS3Resource(res)
			if b != "*" {
				bucket = b
			}
			if p != "" && (prefix == "" || p != "*") {
				prefix = p
			}
		}

		targetDesc := "all buckets"
		if bucket != "*" {
			if prefix == "" || prefix == "*" {
				targetDesc = fmt.Sprintf("bucket '%s'", bucket)
			} else {
				targetDesc = fmt.Sprintf("bucket '%s' under path '%s'", bucket, prefix)
			}
		}

		effectVerb := "Allow"
		if strings.EqualFold(st.Effect, "Deny") {
			effectVerb = "Deny"
		}
		condText := explainConditions(st.Condition)
		summary := fmt.Sprintf("%s %s on %s", effectVerb, humanActionDesc(level, actions), targetDesc)
		if condText != "" {
			summary += " " + condText
		}

		rules = append(rules, PlainPolicyRule{
			StatementIndex: idx,
			Sid:            st.Sid,
			Effect:         effectVerb,
			Bucket:         bucket,
			Prefix:         prefix,
			AccessLevel:    level,
			Actions:        actions,
			Resources:      resources,
			ConditionsText: condText,
			Summary:        summary,
		})
	}
	return rules, nil
}

// SummarizeBucketPolicy produces a consolidated human-readable summary of what a bucket's
// combined Bucket Policy statements and Custom R/W Rules effectively allow and deny.
func SummarizeBucketPolicy(bucket string, plainRules []PlainPolicyRule, rwSummaries []string) []string {
	var out []string
	var allows []string
	var denies []string
	hasWriteDenyAll := false

	for _, r := range plainRules {
		if strings.EqualFold(r.Effect, "Deny") {
			denies = append(denies, r.Summary)
			if (r.Prefix == "" || r.Prefix == "*") && r.ConditionsText == "" && (r.AccessLevel == "write" || r.AccessLevel == "admin") {
				hasWriteDenyAll = true
			}
		} else {
			allows = append(allows, r.Summary)
		}
	}

	if len(plainRules) == 0 && len(rwSummaries) == 0 {
		return []string{fmt.Sprintf("Bucket '%s' has no public Bucket Policy or Custom R/W Rules: only authorized IAM users and Root can access it.", bucket)}
	}

	if len(allows) > 0 {
		out = append(out, "Public / Policy Allows: "+strings.Join(allows, "; ")+".")
	} else {
		out = append(out, fmt.Sprintf("No public Allow rules on '%s': anonymous requests are denied.", bucket))
	}

	if len(denies) > 0 {
		out = append(out, "Explicit Denies (enforced on both anonymous and authenticated IAM users): "+strings.Join(denies, "; ")+".")
	}

	if len(rwSummaries) > 0 {
		out = append(out, "Custom R/W Rules active: "+strings.Join(rwSummaries, "; ")+".")
	}

	if !hasWriteDenyAll {
		out = append(out, "Important: Bucket Policy 'Allow' rules do NOT block writes by authenticated IAM users with IAM write permissions (or Root). Add an explicit Deny or a Custom R/W Rule (with 'Enforce on Root/Owner') to block writes everywhere.")
	}
	return out
}

// BuildPolicyJSONFromPlain converts plain-language rules into valid MinIO IAM JSON.
func BuildPolicyJSONFromPlain(rules []PlainPolicyRule) (string, error) {
	stmts := make([]rawIAMStatement, 0, len(rules))
	for _, r := range rules {
		effect := "Allow"
		if strings.EqualFold(r.Effect, "Deny") {
			effect = "Deny"
		}
		bucket := strings.TrimSpace(r.Bucket)
		if bucket == "" {
			bucket = "*"
		}
		prefix := strings.TrimPrefix(strings.TrimSpace(r.Prefix), "/")

		var actions []string
		switch r.AccessLevel {
		case "read":
			actions = []string{"s3:GetObject", "s3:ListBucket"}
		case "write":
			actions = []string{"s3:PutObject", "s3:DeleteObject", "s3:AbortMultipartUpload"}
		case "readwrite":
			actions = []string{"s3:GetObject", "s3:PutObject", "s3:DeleteObject", "s3:ListBucket", "s3:AbortMultipartUpload"}
		case "list":
			actions = []string{"s3:ListBucket"}
		case "admin":
			actions = []string{"s3:*"}
		default:
			if len(r.Actions) > 0 {
				actions = r.Actions
			} else {
				actions = []string{"s3:GetObject"}
			}
		}

		var resources []string
		if bucket == "*" {
			resources = []string{"arn:aws:s3:::*"}
		} else if prefix == "" {
			resources = []string{
				"arn:aws:s3:::" + bucket,
				"arn:aws:s3:::" + bucket + "/*",
			}
		} else {
			if !strings.HasSuffix(prefix, "*") {
				if !strings.HasSuffix(prefix, "/") {
					prefix += "/*"
				} else {
					prefix += "*"
				}
			}
			resources = []string{
				"arn:aws:s3:::" + bucket,
				"arn:aws:s3:::" + bucket + "/" + prefix,
			}
		}

		stmts = append(stmts, rawIAMStatement{
			Sid:      r.Sid,
			Effect:   effect,
			Action:   actions,
			Resource: resources,
		})
	}
	doc := rawIAMPolicy{
		Version:   "2012-10-17",
		Statement: stmts,
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return "", err
	}
	return string(raw), nil
}
