package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/netguard"
)

func evalSymlinksBestEffort(p string) string {
	if resolved, err := filepath.EvalSymlinks(p); err == nil {
		return resolved
	}
	prefix := p
	var suffix []string
	for {
		if resolved, err := filepath.EvalSymlinks(prefix); err == nil {
			for i := len(suffix) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, suffix[i])
			}
			return resolved
		}
		parent := filepath.Dir(prefix)
		if parent == prefix {
			break
		}
		suffix = append(suffix, filepath.Base(prefix))
		prefix = parent
	}
	return p
}

func pathsOverlap(a, b string) bool {
	cleanA := filepath.Clean(a)
	if absA, err := filepath.Abs(cleanA); err == nil {
		cleanA = absA
	}
	cleanA = evalSymlinksBestEffort(cleanA)
	cleanB := filepath.Clean(b)
	if absB, err := filepath.Abs(cleanB); err == nil {
		cleanB = absB
	}
	cleanB = evalSymlinksBestEffort(cleanB)
	isWithin := func(parent, child string) bool {
		rel, err := filepath.Rel(parent, child)
		if err != nil {
			return false
		}
		return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
	}
	return isWithin(cleanA, cleanB) || isWithin(cleanB, cleanA)
}

func validateAssetsConfig(a AssetsConfig, workspaceRoot string) error {
	if a.MaxImportBytes <= 0 {
		return errors.New("sideload.assets.max_import_bytes must be positive")
	}
	if a.MaxExportBytes <= 0 {
		return errors.New("sideload.assets.max_export_bytes must be positive")
	}
	inbox := strings.TrimSpace(a.InboxDir)
	outbox := strings.TrimSpace(a.OutboxDir)
	if inbox != "" && outbox != "" && pathsOverlap(inbox, outbox) {
		return errors.New("sideload.assets.outbox_dir must be distinct from and non-overlapping with sideload.assets.inbox_dir to preserve read-only inbox isolation")
	}
	if wsRoot := strings.TrimSpace(workspaceRoot); wsRoot != "" {
		if inbox != "" && pathsOverlap(inbox, wsRoot) {
			return errors.New("sideload.assets.inbox_dir must not overlap workspace.root to preserve project isolation")
		}
		if outbox != "" && pathsOverlap(outbox, wsRoot) {
			return errors.New("sideload.assets.outbox_dir must not overlap workspace.root to preserve project isolation")
		}
	}

	syncURL := strings.TrimSpace(a.SyncURL)
	syncStatusURL := strings.TrimSpace(a.SyncStatusURL)
	if syncURL == "" {
		if syncStatusURL != "" {
			return errors.New("sideload.assets.sync_url is required when sideload.assets.sync_status_url is configured")
		}
	} else {
		if inbox == "" {
			return errors.New("sideload.assets.inbox_dir is required when sideload.assets.sync_url is configured")
		}
		if err := validateHTTPTargetURL(syncURL, "sideload.assets.sync_url"); err != nil {
			return err
		}
		if syncStatusURL != "" {
			if err := validateHTTPTargetURL(syncStatusURL, "sideload.assets.sync_status_url"); err != nil {
				return err
			}
		}
		if a.SyncTimeout.Duration <= 0 || a.SyncTimeout.Duration > 2*time.Minute {
			return errors.New("sideload.assets.sync_timeout must be between 1ns and 2m")
		}
		if payload := strings.TrimSpace(a.SyncPayload); payload != "" && !json.Valid([]byte(payload)) {
			return errors.New("sideload.assets.sync_payload must be valid JSON")
		}
		hasBasic := strings.TrimSpace(a.SyncBasicAuthUser) != ""
		hasBearer := strings.TrimSpace(a.SyncBearerTokenEnv) != ""
		if hasBasic && hasBearer {
			return errors.New("sideload.assets.sync_basic_auth_user and sideload.assets.sync_bearer_token_env cannot both be set")
		}
		if err := validateEnvVarName(a.SyncBasicAuthPassEnv, "sideload.assets.sync_basic_auth_password_env", hasBasic); err != nil {
			if hasBasic && strings.TrimSpace(a.SyncBasicAuthPassEnv) == "" {
				return errors.New("sideload.assets.sync_basic_auth_password_env is required when sideload.assets.sync_basic_auth_user is set")
			}
			return err
		}
		if err := validateEnvVarName(a.SyncBearerTokenEnv, "sideload.assets.sync_bearer_token_env", false); err != nil {
			return err
		}
	}

	outboxSyncURL := strings.TrimSpace(a.OutboxSyncURL)
	outboxSyncStatusURL := strings.TrimSpace(a.OutboxSyncStatusURL)
	if outboxSyncURL == "" {
		if outboxSyncStatusURL != "" {
			return errors.New("sideload.assets.outbox_sync_url is required when sideload.assets.outbox_sync_status_url is configured")
		}
	} else {
		if outbox == "" {
			return errors.New("sideload.assets.outbox_dir is required when sideload.assets.outbox_sync_url is configured")
		}
		if err := validateHTTPTargetURL(outboxSyncURL, "sideload.assets.outbox_sync_url"); err != nil {
			return err
		}
		if outboxSyncStatusURL != "" {
			if err := validateHTTPTargetURL(outboxSyncStatusURL, "sideload.assets.outbox_sync_status_url"); err != nil {
				return err
			}
		}
		if a.OutboxSyncTimeout.Duration <= 0 || a.OutboxSyncTimeout.Duration > 2*time.Minute {
			return errors.New("sideload.assets.outbox_sync_timeout must be between 1ns and 2m")
		}
		if payload := strings.TrimSpace(a.OutboxSyncPayload); payload != "" && !json.Valid([]byte(payload)) {
			return errors.New("sideload.assets.outbox_sync_payload must be valid JSON")
		}
		hasBasic := strings.TrimSpace(a.OutboxSyncBasicAuthUser) != ""
		hasBearer := strings.TrimSpace(a.OutboxSyncBearerTokenEnv) != ""
		if hasBasic && hasBearer {
			return errors.New("sideload.assets.outbox_sync_basic_auth_user and sideload.assets.outbox_sync_bearer_token_env cannot both be set")
		}
		if err := validateEnvVarName(a.OutboxSyncBasicAuthPassEnv, "sideload.assets.outbox_sync_basic_auth_password_env", hasBasic); err != nil {
			if hasBasic && strings.TrimSpace(a.OutboxSyncBasicAuthPassEnv) == "" {
				return errors.New("sideload.assets.outbox_sync_basic_auth_password_env is required when sideload.assets.outbox_sync_basic_auth_user is set")
			}
			return err
		}
		if err := validateEnvVarName(a.OutboxSyncBearerTokenEnv, "sideload.assets.outbox_sync_bearer_token_env", false); err != nil {
			return err
		}
	}
	return nil
}

// MaxPreviewFileBytes bounds preview.max_file_bytes below Redis/Valkey's 256 MiB bulk-string
// limit (proto-max-bulk-len) with headroom for JSON envelope metadata.
const MaxPreviewFileBytes = 256*1024*1024 - 128*1024

func validatePreviewConfig(p PreviewConfig, oauthPublicURL, authPublicOrigin, effectiveAuthOrigin string, localDevBypass bool) error {
	if p.MaxFileBytes <= 0 {
		return errors.New("preview.max_file_bytes must be positive")
	}
	//Why: Prevent oversized preview payloads from exceeding Valkey/Redis bulk-string limits or exhausting memory.
	if p.MaxFileBytes > MaxPreviewFileBytes {
		return fmt.Errorf("preview.max_file_bytes cannot exceed %d bytes", MaxPreviewFileBytes)
	}
	if p.DefaultTTL.Duration < time.Second || p.MaxTTL.Duration < time.Second {
		return errors.New("preview.default_ttl and preview.max_ttl must be at least 1s")
	}
	if p.DefaultTTL.Duration > p.MaxTTL.Duration {
		return errors.New("preview.default_ttl cannot exceed preview.max_ttl")
	}
	if p.MaxTTL.Duration > 24*time.Hour {
		return errors.New("preview.max_ttl cannot exceed 24h")
	}
	if p.DialTimeout.Duration <= 0 || p.IOTimeout.Duration <= 0 {
		return errors.New("preview.dial_timeout and preview.io_timeout must be positive")
	}
	if err := validateEnvVarName(p.RedisPasswordEnv, "preview.redis_password_env", false); err != nil {
		return err
	}
	if err := validateEnvVarName(p.SigningSecretEnv, "preview.signing_secret_env", false); err != nil {
		return err
	}

	if rawPub := strings.TrimSpace(p.PublicURL); rawPub != "" {
		normBase, err := netguard.ViewerBase(rawPub)
		if err != nil {
			return fmt.Errorf("invalid preview.public_url: %w", err)
		}
		if !localDevBypass && strings.HasPrefix(normBase, "http://") {
			return errors.New("preview.public_url must use https:// (http:// is only permitted on loopback with auth.local_dev_bypass=true)")
		}
		if effectiveAuthOrigin != "" {
			pubOrigin, err := extractOriginFromBase(normBase)
			if err != nil {
				return fmt.Errorf("invalid preview.public_url origin: %w", err)
			}
			if pubOrigin != effectiveAuthOrigin {
				return fmt.Errorf("preview.public_url origin (%q) conflicts with auth origin (%q)", pubOrigin, effectiveAuthOrigin)
			}
		}
	}

	redisURL := strings.TrimSpace(p.RedisURL)
	if redisURL == "" {
		return nil
	}
	for i := 0; i < len(redisURL); i++ {
		c := redisURL[i]
		if c <= 0x20 || c == 0x7f {
			return errors.New("preview.redis_url contains invalid control or whitespace characters")
		}
	}
	u, err := url.Parse(redisURL)
	if err != nil || (!strings.EqualFold(u.Scheme, "redis") && !strings.EqualFold(u.Scheme, "rediss")) || strings.TrimSpace(u.Hostname()) == "" {
		return errors.New("preview.redis_url must be a valid redis:// or rediss:// URL")
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return errors.New("preview.redis_url must not contain query parameters or fragments")
	}
	if u.User != nil {
		if _, hasPass := u.User.Password(); hasPass {
			return errors.New("preview.redis_url must not contain an embedded password; use preview.redis_password_env instead")
		}
	}
	if dbPath := strings.TrimPrefix(strings.TrimSpace(u.Path), "/"); dbPath != "" {
		if dbIdx, convErr := strconv.Atoi(dbPath); convErr != nil || dbIdx < 0 {
			return fmt.Errorf("preview.redis_url has invalid database index %q", dbPath)
		}
	}

	// Fallback order: preview.public_url -> auth.oauth.public_url -> auth.public_origin.
	effectivePublicURL := strings.TrimSpace(p.PublicURL)
	if effectivePublicURL == "" {
		effectivePublicURL = strings.TrimSpace(oauthPublicURL)
	}
	if effectivePublicURL == "" {
		effectivePublicURL = strings.TrimSpace(authPublicOrigin)
	}
	if effectivePublicURL == "" {
		return errors.New("preview.public_url (or auth.oauth.public_url / auth.public_origin) is required when preview.redis_url is configured")
	}
	normBase, err := netguard.ViewerBase(effectivePublicURL)
	if err != nil {
		return fmt.Errorf("invalid preview.public_url: %w", err)
	}
	if !localDevBypass && strings.HasPrefix(normBase, "http://") {
		return errors.New("preview.public_url must use https:// (http:// is only permitted on loopback with auth.local_dev_bypass=true)")
	}
	return nil
}
