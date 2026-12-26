package model

import "testing"

// The secret header of a custom provider is written, never read back, and
// survives an update that returns the placeholder.
func TestAuthProviderHeaderSecrets(t *testing.T) {
	stored := AuthProvider{Config: AuthProviderConfig{RequestHeaders: []AuthHeader{{Name: "X-Key", Value: "example-key"}, {Name: "X-Site", Value: "example-site"}}}}
	shown := stored.WithoutSecrets()
	for _, h := range shown.Config.RequestHeaders {
		if h.Value != SecretPlaceholder {
			t.Errorf("%s is shown", h.Name)
		}
	}
	if stored.Config.RequestHeaders[0].Value != "example-key" {
		t.Error("masking changed the stored provider")
	}
	update := AuthProviderConfig{RequestHeaders: []AuthHeader{{Name: "x-key", Value: SecretPlaceholder}, {Name: "X-Site", Value: "other"}}}
	update.KeepSecrets(stored.Config)
	if got := update.RequestHeaders; got[0].Value != "example-key" || got[1].Value != "other" {
		t.Errorf("after the update: %+v", got)
	}
}
