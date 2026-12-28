package adminconsole

import (
	"encoding/json"
	"fmt"
	"strings"
)

type rawIAMPolicy struct {
	Version   string            `json:"Version"`
	Statement []rawIAMStatement `json:"Statement"`
}

type rawIAMStatement struct {
	Effect    string `json:"Effect"`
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
	case canRead && canList && !canWrite:
		return "read"
	case canWrite && !canRead:
		return "write"
	case canList && !canRead && !canWrite:
		return "list"
	default:
		return "custom"
	}
}

// ExplainPolicyJSON translates MinIO IAM JSON policy into plain-language rules.
func ExplainPolicyJSON(policyJSON string) ([]PlainPolicyRule, error) {
	var doc rawIAMPolicy
	if err := json.Unmarshal([]byte(policyJSON), &doc); err != nil {
		return nil, err
	}
	rules := make([]PlainPolicyRule, 0, len(doc.Statement))
	for _, st := range doc.Statement {
		actions := toStringSlice(st.Action)
		resources := toStringSlice(st.Resource)
		if len(resources) == 0 {
			resources = []string{"arn:aws:s3:::*"}
		}
		level := classifyAccessLevel(actions)
		for _, res := range resources {
			bucket, prefix := parseS3Resource(res)
			targetDesc := "all buckets"
			if bucket != "*" {
				if prefix == "" || prefix == "*" {
					targetDesc = fmt.Sprintf("bucket '%s'", bucket)
				} else {
					targetDesc = fmt.Sprintf("bucket '%s' under path '%s'", bucket, prefix)
				}
			}
			effectLabel := strings.ToUpper(st.Effect)
			if effectLabel == "" {
				effectLabel = "ALLOW"
			}
			summary := fmt.Sprintf("%s %s access on %s (%s)",
				effectLabel, level, targetDesc, strings.Join(actions, ", "))
			if st.Condition != nil {
				summary += " [with conditions]"
			}
			rules = append(rules, PlainPolicyRule{
				Effect:      st.Effect,
				Bucket:      bucket,
				Prefix:      prefix,
				AccessLevel: level,
				Actions:     actions,
				Summary:     summary,
			})
		}
	}
	return rules, nil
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
			// Include bucket ARN when ListBucket is present, scoped object ARN for prefix.
			resources = []string{
				"arn:aws:s3:::" + bucket,
				"arn:aws:s3:::" + bucket + "/" + prefix,
			}
		}

		stmts = append(stmts, rawIAMStatement{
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
