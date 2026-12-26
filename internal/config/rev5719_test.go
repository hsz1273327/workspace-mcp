package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestValidateSubagentConfig_RejectsWorkspaceOverlap(t *testing.T) {
	ws := "/workspaces"
	srv := Default().Server
	cases := []struct {
		name   string
		mutate func(*SubagentConfig)
	}{
		{
			name: "session_dir inside workspace",
			mutate: func(s *SubagentConfig) {
				s.SessionDir = "/workspaces/sessions"
			},
		},
		{
			name: "review_prompt_file inside workspace",
			mutate: func(s *SubagentConfig) {
				s.ReviewPromptFile = "/workspaces/prompts/review.md"
			},
		},
		{
			name: "full_review_prompt_file inside workspace",
			mutate: func(s *SubagentConfig) {
				s.FullReviewPromptFile = "/workspaces/prompts/full.md"
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := Default().Sideload.Subagent
			s.Enabled = true
			s.ReviewEnabled = true
			s.Runtime = "direct"
			s.Binary = "pi"
			tc.mutate(&s)
			if err := validateSubagentConfig(s, srv, ws); err == nil {
				t.Fatalf("expected workspace overlap error for %s", tc.name)
			}
		})
	}
}

func TestValidateCredentialsConfig_RejectsWorkspaceOverlap(t *testing.T) {
	ws := "/workspaces"
	cases := []struct {
		name string
		cfg  CredentialsConfig
	}{
		{
			name: "ssh_key_path inside workspace",
			cfg: CredentialsConfig{
				Git: GitCredentialsConfig{SSHKeyPath: "/workspaces/.ssh/id_ed25519"},
			},
		},
		{
			name: "ssh_known_hosts_path inside workspace",
			cfg: CredentialsConfig{
				Git: GitCredentialsConfig{
					SSHKeyPath:        "/home/workspace/.ssh/id_ed25519",
					SSHKnownHostsPath: "/workspaces/.ssh/known_hosts",
				},
			},
		},
		{
			name: "per-host ssh_key_path inside workspace",
			cfg: CredentialsConfig{
				Git: GitCredentialsConfig{
					Hosts: map[string]GitHostCredentialsConfig{
						"git.example.com": {SSHKeyPath: "/workspaces/.ssh/id_ed25519"},
					},
				},
			},
		},
		{
			name: "per-host ssh_known_hosts_path inside workspace",
			cfg: CredentialsConfig{
				Git: GitCredentialsConfig{
					Hosts: map[string]GitHostCredentialsConfig{
						"git.example.com": {
							SSHKeyPath:        "/home/workspace/.ssh/id_ed25519",
							SSHKnownHostsPath: "/workspaces/.ssh/known_hosts",
						},
					},
				},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := validateCredentialsConfig(tc.cfg, ws); err == nil {
				t.Fatalf("expected workspace overlap error for %s", tc.name)
			}
		})
	}
}

func TestValidateAuthConfig_CloudflareAccessStrictValidation(t *testing.T) {
	badDomains := []string{
		"https://",
		"https://team.cloudflareaccess.com/extra",
		"https://team.cloudflareaccess.com?foo=bar",
		"https://team.cloudflareaccess.com?",
		"https://team.cloudflareaccess.com/#",
		"https://user:pass@team.cloudflareaccess.com",
		"http://team.cloudflareaccess.com",
	}
	for _, d := range badDomains {
		auth := AuthConfig{
			Mode: "cloudflare_access",
			CloudflareAccess: CloudflareAccessConfig{
				TeamDomain: d,
				Audience:   "aud-tag",
			},
		}
		if _, err := validateAuthConfig(auth, "127.0.0.1", "/workspaces"); err == nil {
			t.Fatalf("expected error for malformed team_domain %q", d)
		}
	}
	badAud := AuthConfig{
		Mode: "cloudflare_access",
		CloudflareAccess: CloudflareAccessConfig{
			TeamDomain: "https://team.cloudflareaccess.com",
			Audience:   "aud-tag\nnext",
		},
	}
	if _, err := validateAuthConfig(badAud, "127.0.0.1", "/workspaces"); err == nil {
		t.Fatal("expected error for audience with newline control char")
	}
}

func TestValidateSMTPHost_RejectsBracketedIPv6(t *testing.T) {
	if err := validateSMTPHost("[::1]", "notifications.email.smtp_host"); err == nil {
		t.Fatal("expected error for bracketed IPv6 literal")
	}
	if err := validateSMTPHost("::1", "notifications.email.smtp_host"); err != nil {
		t.Fatalf("expected bare IPv6 literal to pass, got %v", err)
	}
}

func TestValidateCredentialsConfig_AllowsPerHostWhenWorkspaceRootEmpty(t *testing.T) {
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	cfg := CredentialsConfig{
		Git: GitCredentialsConfig{
			Hosts: map[string]GitHostCredentialsConfig{
				"git.example.com": {
					SSHKeyPath:        filepath.Join(cwd, "id_ed25519"),
					SSHKnownHostsPath: filepath.Join(cwd, "known_hosts"),
				},
			},
		},
	}
	if err := validateCredentialsConfig(cfg, ""); err != nil {
		t.Fatalf("expected nil error when workspaceRoot is empty, got %v", err)
	}
}
