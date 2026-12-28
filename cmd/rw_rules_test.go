package cmd

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/minio/minio/internal/auth"
	"github.com/minio/pkg/v3/policy"
)

func TestBucketPolicyExplicitDenyForAuthenticatedUsers(t *testing.T) {
	const statusPolicyJSON = `{
		"Version": "2012-10-17",
		"Statement": [
			{
				"Sid": "PublicGetObjectOnly",
				"Effect": "Allow",
				"Principal": {"AWS": ["*"]},
				"Action": ["s3:GetObject"],
				"Resource": ["arn:aws:s3:::status/*"]
			},
			{
				"Sid": "DenyBlockedIPs",
				"Effect": "Deny",
				"Principal": {"AWS": ["*"]},
				"Action": ["s3:*"],
				"Resource": ["arn:aws:s3:::status", "arn:aws:s3:::status/*"],
				"Condition": {"IpAddress": {"aws:SourceIp": ["10.171.20.0/24"]}}
			},
			{
				"Sid": "DenyWrite_dd",
				"Effect": "Deny",
				"Principal": {"AWS": ["*"]},
				"Action": ["s3:PutObject", "s3:DeleteObject", "s3:AbortMultipartUpload"],
				"Resource": ["arn:aws:s3:::status/dd/*"]
			}
		]
	}`

	bp, err := policy.ParseBucketPolicyConfig(strings.NewReader(statusPolicyJSON), "status")
	if err != nil {
		t.Fatalf("ParseBucketPolicyConfig: %v", err)
	}

	req := httptest.NewRequest("PUT", "http://127.0.0.1:9000/status/dd/test.txt", nil)
	req.RemoteAddr = "172.28.117.33:50000"
	cred := auth.Credentials{AccessKey: "app-writer"}

	args := policy.BucketPolicyArgs{
		AccountName:     cred.AccessKey,
		Action:          policy.PutObjectAction,
		BucketName:      "status",
		ObjectName:      "dd/test.txt",
		ConditionValues: getConditionValues(req, "", cred),
	}

	denied := false
	for _, st := range bp.Statements {
		if st.Effect == policy.Deny && !st.IsAllowed(args) {
			denied = true
			break
		}
	}
	if !denied {
		t.Fatalf("expected explicit Deny for PutObject on status/dd/test.txt")
	}

	// Non-dd prefix from allowed IP should NOT trigger explicit Deny
	argsOther := args
	argsOther.ObjectName = "ok/test.txt"
	deniedOther := false
	for _, st := range bp.Statements {
		if st.Effect == policy.Deny && !st.IsAllowed(argsOther) {
			deniedOther = true
			break
		}
	}
	if deniedOther {
		t.Fatalf("did not expect explicit Deny for PutObject on status/ok/test.txt")
	}
}
