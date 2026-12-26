package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/hsz1273327/workspace-mcp/internal/preview"
	"github.com/hsz1273327/workspace-mcp/internal/security"
	"github.com/hsz1273327/workspace-mcp/internal/workspace"
)

func TestReadAudioToolRegistrationAndAudioContent(t *testing.T) {
	deps := newTestDeps(t, true)
	repoDir := filepath.Join(deps.Config.Workspace.Root, "github.com", "owner", "demo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	wavBytes := []byte("RIFF\x24\x00\x00\x00WAVEfmt \x10\x00\x00\x00")
	if err := os.WriteFile(filepath.Join(repoDir, "ping.wav"), wavBytes, 0o600); err != nil {
		t.Fatalf("write wav: %v", err)
	}

	session, cleanup := connectTestSession(t, deps)
	defer cleanup()

	names := toolNamesSet(t, session)
	if !names["read_media"] {
		t.Fatal("expected read_media to always be registered")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	res, err := session.CallTool(ctx, &sdkmcp.CallToolParams{
		Name: "read_media",
		Arguments: map[string]any{
			"path": "github.com/owner/demo/ping.wav",
		},
	})
	if err != nil {
		t.Fatalf("CallTool read_media: %v", err)
	}
	if res.IsError || len(res.Content) != 2 {
		t.Fatalf("expected TextContent + AudioContent from read_media, got isError=%v len=%d", res.IsError, len(res.Content))
	}

	metaText, ok := res.Content[0].(*sdkmcp.TextContent)
	if !ok {
		t.Fatalf("expected first content block to be *sdkmcp.TextContent, got %T", res.Content[0])
	}
	var parsed workspace.ReadMediaResult
	if err := json.Unmarshal([]byte(metaText.Text), &parsed); err != nil {
		t.Fatalf("unmarshal media metadata: %v", err)
	}
	if parsed.MediaType != "audio" || parsed.MIMEType != "audio/wav" || parsed.Source != "workspace" {
		t.Fatalf("unexpected media metadata: %+v", parsed)
	}

	audioContent, ok := res.Content[1].(*sdkmcp.AudioContent)
	if !ok {
		t.Fatalf("expected second content block to be *sdkmcp.AudioContent, got %T", res.Content[1])
	}
	if audioContent.MIMEType != "audio/wav" || !bytes.Equal(audioContent.Data, wavBytes) {
		t.Fatalf("unexpected AudioContent: mime=%q len=%d", audioContent.MIMEType, len(audioContent.Data))
	}
}

func TestMultimodalContainerPathGuards(t *testing.T) {
	deps := newTestDeps(t, true)
	repoDir := filepath.Join(deps.Config.Workspace.Root, "github.com", "owner", "demo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}

	session, cleanup := connectTestSession(t, deps)
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	for _, toolName := range []string{"read_media"} {
		// Missing both path and container_path -> error.
		res, err := session.CallTool(ctx, &sdkmcp.CallToolParams{
			Name:      toolName,
			Arguments: map[string]any{},
		})
		if err == nil && !res.IsError {
			t.Errorf("%s: expected error when neither path nor container_path is provided", toolName)
		}

		// container_path without work_dir -> error.
		res, err = session.CallTool(ctx, &sdkmcp.CallToolParams{
			Name: toolName,
			Arguments: map[string]any{
				"container_path": "/tmp/test.bin",
			},
		})
		if err == nil && !res.IsError {
			t.Errorf("%s: expected error when work_dir is omitted with container_path", toolName)
		}

		// Direct-mode repo with container_path -> rejected (never reads host filesystem).
		res, err = session.CallTool(ctx, &sdkmcp.CallToolParams{
			Name: toolName,
			Arguments: map[string]any{
				"work_dir":       "github.com/owner/demo",
				"container_path": "/tmp/test.bin",
			},
		})
		if err == nil && !res.IsError {
			t.Errorf("%s: expected direct-mode repo to reject container_path", toolName)
		}
	}
}

type fixedClientIDMiddleware struct {
	clientID string
}

func (m fixedClientIDMiddleware) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := security.WithOAuthClientID(r.Context(), m.clientID)
		ctx = security.WithProvenance(ctx, security.ProvenanceBearer)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func TestReviewerReadImageWorkspaceAllowedButContainerPathRequiresRunBash(t *testing.T) {
	deps := newTestDeps(t, true)
	deps.Config.Preview.RedisURL = "redis://127.0.0.1:6379/0"
	deps.Auth = fixedClientIDMiddleware{clientID: "reviewer-1"}
	authorizer := newTestAuthorizer(t, deps.Config, map[string]testClientPolicy{
		"reviewer-1": {Role: security.RoleReviewer},
	})
	deps.Authorizer = authorizer

	// Reviewer preset allows create_preview_link for workspace paths; its container_path
	// branch is additionally gated on run_bash capability inside the tool handler.
	previewSvc, err := preview.NewService(preview.Options{
		Store:         newMemPreviewStore(),
		PublicBaseURL: "https://mcp.example.com",
		SigningSecret: []byte("mcp-preview-test-secret-key-32bytes"),
		DefaultTTL:    30 * time.Minute,
		MaxTTL:        2 * time.Hour,
		MaxFileBytes:  1024 * 1024,
	})
	if err != nil {
		t.Fatalf("preview.NewService: %v", err)
	}
	deps.Preview = previewSvc

	repoDir := filepath.Join(deps.Config.Workspace.Root, "github.com", "org", "sample")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "pixel.png"), makeTinyTestPNG(t), 0o644); err != nil {
		t.Fatal(err)
	}

	session, cleanup := connectTestSession(t, deps)
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	okRes, err := session.CallTool(ctx, &sdkmcp.CallToolParams{
		Name: "read_media",
		Arguments: map[string]any{
			"path": "github.com/org/sample/pixel.png",
		},
	})
	if err != nil || okRes.IsError || len(okRes.Content) != 2 {
		t.Fatalf("expected reviewer to read workspace path image via read_media, got err=%v res=%+v", err, okRes)
	}

	deniedRes, deniedErr := session.CallTool(ctx, &sdkmcp.CallToolParams{
		Name: "read_media",
		Arguments: map[string]any{
			"work_dir":       "github.com/org/sample",
			"container_path": "/tmp/outside-repo.png",
		},
	})
	if deniedErr == nil && (deniedRes == nil || !deniedRes.IsError) {
		t.Fatalf("expected reviewer container_path read to be denied, got res=%+v err=%v", deniedRes, deniedErr)
	}
	var denialText string
	if deniedErr != nil {
		denialText = deniedErr.Error()
	}
	if deniedRes != nil && len(deniedRes.Content) > 0 {
		if text, ok := deniedRes.Content[0].(*sdkmcp.TextContent); ok {
			denialText += " " + text.Text
		}
	}
	if !strings.Contains(denialText, "run_bash") {
		t.Fatalf("expected denial to mention run_bash capability, got %q", denialText)
	}

	// create_preview_link with a workspace path is allowed for reviewers...
	previewRes, previewErr := session.CallTool(ctx, &sdkmcp.CallToolParams{
		Name: "create_preview_link",
		Arguments: map[string]any{
			"path": "github.com/org/sample/pixel.png",
		},
	})
	if previewErr != nil || previewRes == nil || previewRes.IsError || len(previewRes.Content) == 0 {
		t.Fatalf("expected reviewer to create a workspace preview link, got res=%+v err=%v", previewRes, previewErr)
	}
	linkText, ok := previewRes.Content[0].(*sdkmcp.TextContent)
	if !ok {
		t.Fatalf("expected TextContent for preview link, got %T", previewRes.Content[0])
	}
	var link preview.CreateResult
	if err := json.Unmarshal([]byte(linkText.Text), &link); err != nil {
		t.Fatalf("unmarshal create_preview_link result: %v", err)
	}
	if !strings.HasPrefix(link.URL, "https://mcp.example.com/preview/") {
		t.Fatalf("unexpected preview URL for reviewer workspace path: %s", link.URL)
	}

	// ...but container_path reads require run_bash capability.
	previewDeniedRes, previewDeniedErr := session.CallTool(ctx, &sdkmcp.CallToolParams{
		Name: "create_preview_link",
		Arguments: map[string]any{
			"work_dir":       "github.com/org/sample",
			"container_path": "/tmp/outside-repo.png",
		},
	})
	if previewDeniedErr == nil && (previewDeniedRes == nil || !previewDeniedRes.IsError) {
		t.Fatalf("expected reviewer container_path preview to be denied, got res=%+v err=%v", previewDeniedRes, previewDeniedErr)
	}
	var previewDenialText string
	if previewDeniedErr != nil {
		previewDenialText = previewDeniedErr.Error()
	}
	if previewDeniedRes != nil && len(previewDeniedRes.Content) > 0 {
		if text, ok := previewDeniedRes.Content[0].(*sdkmcp.TextContent); ok {
			previewDenialText += " " + text.Text
		}
	}
	if !strings.Contains(previewDenialText, "run_bash") {
		t.Fatalf("expected container_path preview denial to mention run_bash capability, got %q", previewDenialText)
	}
}
