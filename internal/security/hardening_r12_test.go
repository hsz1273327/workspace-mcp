package security

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestDiscoverOIDCMetadataCombinesSplitEndpoints(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			// Only supplies jwks_uri.
			_ = json.NewEncoder(w).Encode(map[string]string{
				"jwks_uri": srv.URL + "/jwks.json",
			})
		case "/.well-known/oauth-authorization-server":
			// Supplies userinfo_endpoint (and a different jwks_uri that must not overwrite the first).
			_ = json.NewEncoder(w).Encode(map[string]string{
				"jwks_uri":          srv.URL + "/secondary-jwks.json",
				"userinfo_endpoint": srv.URL + "/userinfo",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	v := &OAuthVerifier{
		issuer: srv.URL,
		client: srv.Client(),
	}
	if err := v.discoverOIDCMetadata(context.Background()); err != nil {
		t.Fatalf("discoverOIDCMetadata: %v", err)
	}

	if want := srv.URL + "/jwks.json"; v.discoveredJWKS != want {
		t.Errorf("discoveredJWKS = %q, want %q", v.discoveredJWKS, want)
	}
	if want := srv.URL + "/userinfo"; v.discoveredUserInfo != want {
		t.Errorf("discoveredUserInfo = %q, want %q", v.discoveredUserInfo, want)
	}
}
