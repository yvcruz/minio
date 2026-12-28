package rwrules

import "testing"

func TestDenyWritePrefixEvenForAuthenticatedAndOwner(t *testing.T) {
	rules := []Rule{
		{
			ID:             "deny-status-dd",
			Name:           "Protect status/dd writes",
			Enabled:        true,
			Effect:         EffectDeny,
			Operations:     []Operation{OpWrite, OpDelete},
			Bucket:         "status",
			Prefix:         "dd/*",
			Principals:     []string{"*"},
			EnforceOnOwner: true,
		},
	}

	// Authenticated IAM user trying to PutObject into status/dd/file.txt -> DENY
	dec, _ := Evaluate(rules, EvalInput{
		Action:    "s3:PutObject",
		Bucket:    "status",
		Object:    "dd/file.txt",
		Principal: "app-user",
		IsOwner:   false,
	})
	if dec != DecisionDeny {
		t.Fatalf("expected DecisionDeny for IAM PutObject on status/dd/file.txt, got %v", dec)
	}

	// Root/Owner trying MultipartUpload into status/dd/nested/big.bin -> DENY (EnforceOnOwner=true)
	dec, _ = Evaluate(rules, EvalInput{
		Action:    "s3:CreateMultipartUpload",
		Bucket:    "status",
		Object:    "dd/nested/big.bin",
		Principal: "minioadmin",
		IsOwner:   true,
	})
	if dec != DecisionDeny {
		t.Fatalf("expected DecisionDeny for owner CreateMultipartUpload on status/dd/, got %v", dec)
	}

	// Reading from status/dd/file.txt -> NoMatch (allowed by bucket/IAM policy)
	dec, _ = Evaluate(rules, EvalInput{
		Action:    "s3:GetObject",
		Bucket:    "status",
		Object:    "dd/file.txt",
		Principal: "app-user",
	})
	if dec != DecisionNoMatch {
		t.Fatalf("expected DecisionNoMatch for GetObject on status/dd/file.txt, got %v", dec)
	}

	// Writing to status/other/file.txt -> NoMatch
	dec, _ = Evaluate(rules, EvalInput{
		Action:    "s3:PutObject",
		Bucket:    "status",
		Object:    "other/file.txt",
		Principal: "app-user",
	})
	if dec != DecisionNoMatch {
		t.Fatalf("expected DecisionNoMatch for PutObject on status/other/file.txt, got %v", dec)
	}
}

func TestDenyOverridesAllowAndCIDRMatch(t *testing.T) {
	rules := []Rule{
		{
			ID:         "allow-status-read",
			Name:       "Allow status read",
			Enabled:    true,
			Effect:     EffectAllow,
			Operations: []Operation{OpRead},
			Bucket:     "status",
			Prefix:     "*",
		},
		{
			ID:          "deny-blocked-cidr",
			Name:        "Deny 198.51.100.0/24",
			Enabled:     true,
			Effect:      EffectDeny,
			Operations:  []Operation{OpRead, OpWrite, OpDelete, OpList},
			Bucket:      "status",
			Prefix:      "*",
			SourceCIDRs: []string{"198.51.100.0/24"},
		},
	}

	dec, _ := Evaluate(rules, EvalInput{
		Action:   "s3:GetObject",
		Bucket:   "status",
		Object:   "health.json",
		SourceIP: "198.51.100.45:54321",
	})
	if dec != DecisionDeny {
		t.Fatalf("expected DecisionDeny for blocked CIDR, got %v", dec)
	}

	dec, _ = Evaluate(rules, EvalInput{
		Action:   "s3:GetObject",
		Bucket:   "status",
		Object:   "health.json",
		SourceIP: "203.0.113.10:12345",
	})
	if dec != DecisionAllow {
		t.Fatalf("expected DecisionAllow for non-blocked IP, got %v", dec)
	}
}

func TestFolderNamingRegexRule(t *testing.T) {
	rules := []Rule{
		{
			ID:             "cuba-phone-folder",
			Name:           "Require 10-char folder starting with 535 or 536",
			Enabled:        true,
			Effect:         EffectDeny,
			Operations:     []Operation{OpWrite},
			Bucket:         "status",
			KeyRegex:       `^(535|536)[0-9]{7}(/|$)`,
			KeyRegexMode:   "require",
			Principals:     []string{"*"},
			EnforceOnOwner: true,
		},
	}

	// Valid 10-char folder starting with 535 or 536 -> allowed (NoMatch)
	for _, valid := range []string{"5351234567/", "5369876543/data.json"} {
		dec, _ := Evaluate(rules, EvalInput{
			Action:    "s3:PutObject",
			Bucket:    "status",
			Object:    valid,
			Principal: "app",
			IsOwner:   true,
		})
		if dec != DecisionNoMatch {
			t.Fatalf("expected valid key %q to pass, got %v", valid, dec)
		}
	}

	// Invalid folder names -> DecisionDeny
	for _, invalid := range []string{"5371234567/a.txt", "535123/a.txt", "53512345678/a.txt", "other/a.txt"} {
		dec, _ := Evaluate(rules, EvalInput{
			Action:    "s3:PutObject",
			Bucket:    "status",
			Object:    invalid,
			Principal: "app",
			IsOwner:   true,
		})
		if dec != DecisionDeny {
			t.Fatalf("expected invalid key %q to be denied, got %v", invalid, dec)
		}
	}
}

func TestUserAgentBlockRule(t *testing.T) {
	rules := []Rule{
		{
			ID:             "block-ua",
			Name:           "Block curl and python-requests",
			Enabled:        true,
			Effect:         EffectDeny,
			Operations:     []Operation{OpRead, OpWrite, OpDelete, OpList},
			Bucket:         "status",
			UserAgents:     []string{"curl", "python-requests/*", "BadBot"},
			EnforceOnOwner: true,
		},
	}

	for _, blocked := range []string{"curl/8.4.0", "python-requests/2.31.0", "MyBadBot/1.0"} {
		dec, _ := Evaluate(rules, EvalInput{
			Action:    "s3:GetObject",
			Bucket:    "status",
			Object:    "info.json",
			UserAgent: blocked,
			IsOwner:   true,
		})
		if dec != DecisionDeny {
			t.Fatalf("expected User-Agent %q to be denied, got %v", blocked, dec)
		}
	}

	dec, _ := Evaluate(rules, EvalInput{
		Action:    "s3:GetObject",
		Bucket:    "status",
		Object:    "info.json",
		UserAgent: "MinIO (linux; amd64) minio-go/v7.0.91",
		IsOwner:   true,
	})
	if dec != DecisionNoMatch {
		t.Fatalf("expected legitimate User-Agent to pass, got %v", dec)
	}
}

func TestExtensionFilterRule(t *testing.T) {
	rules := []Rule{
		{
			ID:                "only-img-video",
			Name:              "Allow only selected image and video extensions",
			Enabled:           true,
			Effect:            EffectDeny,
			Operations:        []Operation{OpWrite},
			Bucket:            "status",
			KeyRegex:          `^(535|536)[0-9]{7}/[^/]+$`,
			KeyRegexMode:      "require",
			AllowedExtensions: []string{"jpg", "png", "mp4"},
			ExtensionsMode:    "require",
			EnforceOnOwner:    true,
		},
	}

	// Valid folder + allowed extension -> NoMatch (allowed)
	for _, okKey := range []string{"5355161538/pic.JPG", "5361234567/clip.mp4"} {
		dec, _ := Evaluate(rules, EvalInput{
			Action:  "s3:PutObject",
			Bucket:  "status",
			Object:  okKey,
			IsOwner: true,
		})
		if dec != DecisionNoMatch {
			t.Fatalf("expected %q to pass, got %v", okKey, dec)
		}
	}

	// Valid folder + disallowed extension, or invalid folder + allowed extension -> DecisionDeny
	for _, badKey := range []string{"5355161538/doc.pdf", "5355161538/gif.gif", "5375161538/pic.jpg", "5355161538/"} {
		dec, _ := Evaluate(rules, EvalInput{
			Action:  "s3:PutObject",
			Bucket:  "status",
			Object:  badKey,
			IsOwner: true,
		})
		if dec != DecisionDeny {
			t.Fatalf("expected %q to be denied, got %v", badKey, dec)
		}
	}
}
