package authx

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestOAuth2CallbackUsesServerSideState(t *testing.T) {
	var tokenRedirect string
	mux := http.NewServeMux()
	server := httptest.NewServer(mux)
	defer server.Close()

	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}
		tokenRedirect = r.Form.Get("redirect_uri")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"access","token_type":"bearer"}`))
	})
	mux.HandleFunc("/user", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer access" {
			t.Fatalf("unexpected authorization header %q", r.Header.Get("Authorization"))
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":             "subject-1",
			"email":          "user@example.com",
			"email_verified": true,
			"name":           "Example User",
		})
	})

	parsed, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	redirectURI := server.URL + "/callback"
	store := NewMemoryStore()
	provider, err := NewOAuth2Provider(store, OAuth2Config{
		ID:                    "social",
		AuthorizationURL:      server.URL + "/authorize",
		TokenURL:              server.URL + "/token",
		UserInfoURL:           server.URL + "/user",
		ClientID:              "client",
		ClientSecret:          "secret",
		Scopes:                []string{"profile", "email"},
		RedirectURIs:          []string{redirectURI},
		AllowedHosts:          []string{parsed.Hostname()},
		AllowHTTPForLocalhost: true,
		HTTPClient:            server.Client(),
		Mapper: func(info map[string]any) (string, string, string, bool, error) {
			subject, _ := info["id"].(string)
			email, _ := info["email"].(string)
			name, _ := info["name"].(string)
			verified, _ := info["email_verified"].(bool)
			return subject, email, name, verified, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	begun, err := provider.Begin(context.Background(), BeginRequest{
		TenantID:    "tenant-a",
		RedirectURI: redirectURI,
		ReturnTo:    "/console",
		Now:         time.Now().UTC(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(begun.RedirectURL, "code_challenge_method=S256") {
		t.Fatalf("PKCE was not included: %s", begun.RedirectURL)
	}

	identity, err := provider.Complete(context.Background(), CallbackRequest{
		Code:  "authorization-code",
		State: begun.ID,
		Now:   time.Now().UTC(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if identity.ProviderSubject != "subject-1" || identity.LoginTenantID != "tenant-a" {
		t.Fatalf("unexpected identity: %+v", identity)
	}
	if tokenRedirect != redirectURI {
		t.Fatalf("token redirect_uri=%q want %q", tokenRedirect, redirectURI)
	}
}
