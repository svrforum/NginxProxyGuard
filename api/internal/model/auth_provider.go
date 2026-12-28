package model

import (
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Validation for ForwardAuth fields that get interpolated into nginx directives.
// Defense-in-depth (nginx -t also gates before reload): reject anything that could
// break out of the intended directive and inject config. (#179 security review)
var (
	// chars that terminate / open an nginx directive or comment
	nginxUnsafeChars = regexp.MustCompile(`[;{}#\n\r]`)
	// a location/URL path: starts with /, no whitespace or nginx-breaking chars.
	// A backslash at the end would take in the ";" or space that follows it.
	nginxPathRe = regexp.MustCompile(`^/([^\s;{}#]*[^\s;{}#\\])?$`)
	// HTTP header name
	httpHeaderNameRe = regexp.MustCompile(`^[A-Za-z0-9-]+$`)
	// nginx variable / upstream-header token
	nginxVarRe = regexp.MustCompile(`^[A-Za-z0-9_]+$`)
)

// AuthProviderTypes is the set the database CHECK constraint enforces
// (auth_providers_type_check). Kept here so the API can refuse a bad value
// before the INSERT does.
var AuthProviderTypes = []string{"authelia", "authentik", "custom"}

// ValidateAuthProviderType rejects an out-of-enum provider type. Without it the
// DB CHECK was the only line of defense, so a typo came back as a 500 carrying
// the raw driver message instead of a 400 naming the allowed values (#269).
func ValidateAuthProviderType(t string) error {
	for _, allowed := range AuthProviderTypes {
		if t == allowed {
			return nil
		}
	}
	return fmt.Errorf("%w: type must be one of %s", ErrInvalidInput, strings.Join(AuthProviderTypes, ", "))
}

// ValidateProviderURL rejects provider URLs that aren't plain http(s) targets or
// that contain characters which would break the generated proxy_pass directive.
func ValidateProviderURL(u string) error {
	u = strings.TrimSpace(u)
	if u == "" {
		return fmt.Errorf("invalid: provider_url is required")
	}
	if !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
		return fmt.Errorf("invalid: provider_url must start with http:// or https://")
	}
	if strings.ContainsAny(u, " \t\"'\\") || nginxUnsafeChars.MatchString(u) {
		return fmt.Errorf("invalid: provider_url contains unsafe characters")
	}
	return nil
}

// Validate checks custom-provider config fields that are templated into nginx.
// Presets (authelia/authentik) ignore these fields (directives are hardcoded), so
// only the custom type needs field validation.
func (c *AuthProviderConfig) Validate(providerType string) error {
	if providerType != "custom" {
		return nil
	}
	if c.VerifyPath != "" && !nginxPathRe.MatchString(c.VerifyPath) {
		return fmt.Errorf("invalid: verify_path must be a URL path (e.g. /oauth2/auth)")
	}
	for _, p := range c.PublicPaths {
		if !nginxPathRe.MatchString(p) {
			return fmt.Errorf("invalid: public path %q must be a URL path", p)
		}
	}
	for _, h := range c.RequestHeaders {
		if !httpHeaderNameRe.MatchString(h.Name) {
			return fmt.Errorf("invalid: request header name %q", h.Name)
		}
		if nginxUnsafeChars.MatchString(h.Value) || h.Value != "" && !IsNginxArgument(NginxTrim(h.Value)) {
			return fmt.Errorf("invalid: request header value for %q contains unsafe characters", h.Name)
		}
	}
	for _, h := range c.ResponseHeaders {
		if !nginxVarRe.MatchString(h.Var) || !nginxVarRe.MatchString(h.Upstream) {
			return fmt.Errorf("invalid: response header var/upstream must be alphanumeric/underscore")
		}
		if !httpHeaderNameRe.MatchString(h.Forward) {
			return fmt.Errorf("invalid: response forward header %q", h.Forward)
		}
	}
	if c.SigninRedirect != "" && (nginxUnsafeChars.MatchString(c.SigninRedirect) || !IsNginxArgument(NginxTrim(c.SigninRedirect))) {
		return fmt.Errorf("invalid: signin_redirect contains unsafe characters")
	}
	return nil
}

// ValidateAuthBypassPath checks a per-host bypass path that is templated into a
// `location <path> { ... }` block.
func ValidateAuthBypassPath(p string) error {
	if !nginxPathRe.MatchString(p) {
		return fmt.Errorf("invalid: auth bypass path %q must be a URL path (e.g. /api)", p)
	}
	return nil
}

// AuthProvider is a reusable external ForwardAuth verifier (Authelia / Authentik
// / custom) that proxy hosts can reference to gate traffic via nginx auth_request.
type AuthProvider struct {
	ID          string             `json:"id"`
	Name        string             `json:"name"`
	Type        string             `json:"type"`         // "authelia" | "authentik" | "custom"
	ProviderURL string             `json:"provider_url"` // base URL, e.g. http://127.0.0.1:9091 (resolved value when container-backed)
	Config      AuthProviderConfig `json:"config"`       // custom-only knobs; empty for presets
	TimeoutMs   int                `json:"timeout_ms"`
	Enabled     bool               `json:"enabled"`
	// Optional Docker-container target for the verify endpoint (#181). When set,
	// ProviderURL is derived as ContainerScheme://<resolved IP>:ContainerPort and
	// re-resolved on container IP change (mirrors proxy_hosts #150/#151). Nil = manual URL.
	ContainerName    *string `json:"container_name,omitempty"`
	ContainerNetwork *string `json:"container_network,omitempty"`
	ContainerPort    *int    `json:"container_port,omitempty"`
	ContainerScheme  *string `json:"container_scheme,omitempty"`
	// Read-only container-reconcile health (#181 follow-up). Populated by the scheduler;
	// transient runtime state (not config, not backed up). Empty for manual-URL providers.
	LastResolvedIP      *string    `json:"last_resolved_ip,omitempty"`
	LastReconcileAt     *time.Time `json:"last_reconcile_at,omitempty"`
	LastReconcileStatus string     `json:"last_reconcile_status,omitempty"` // "ok" | "failed"
	LastReconcileError  string     `json:"last_reconcile_error,omitempty"`
	ReconcileFailCount  int        `json:"reconcile_fail_count"`
	CreatedAt           time.Time  `json:"created_at"`
	UpdatedAt           time.Time  `json:"updated_at"`
}

// AuthProviderConfig holds custom-provider knobs (ignored for authelia/authentik,
// whose directives are generated from verified presets). Stored as jsonb.
type AuthProviderConfig struct {
	VerifyPath        string               `json:"verify_path,omitempty"`        // appended to ProviderURL for auth_request, e.g. /oauth2/auth
	RequestHeaders    []AuthHeader         `json:"request_headers,omitempty"`    // proxy_set_header lines in the verify location
	ResponseHeaders   []AuthResponseHeader `json:"response_headers,omitempty"`   // copied from verifier to backend
	SigninMode        string               `json:"signin_mode,omitempty"`        // "location_header" | "redirect_template"
	SigninRedirect    string               `json:"signin_redirect,omitempty"`    // template for redirect_template mode
	PublicPaths       []string             `json:"public_paths,omitempty"`       // non-gated callback paths proxied to the verifier
	CookiePassthrough bool                 `json:"cookie_passthrough,omitempty"` // re-emit Set-Cookie from verifier
	LargeBuffers      bool                 `json:"large_buffers,omitempty"`      // big proxy buffers for large auth headers
}

// AuthHeader is a request header sent to the verifier (proxy_set_header Name Value;).
type AuthHeader struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// WithoutSecrets returns the provider as the API answers with it. The value of a
// request header is what proves NPG to the verifier, so it is written only;
// SecretPlaceholder stands for it.
func (p AuthProvider) WithoutSecrets() AuthProvider {
	headers := make([]AuthHeader, len(p.Config.RequestHeaders))
	for i, h := range p.Config.RequestHeaders {
		headers[i] = AuthHeader{Name: h.Name, Value: SecretPlaceholder}
	}
	if len(headers) > 0 {
		p.Config.RequestHeaders = headers
	}
	return p
}

// KeepSecrets puts the stored value where the caller sent back the placeholder.
func (c *AuthProviderConfig) KeepSecrets(stored AuthProviderConfig) {
	for i, h := range c.RequestHeaders {
		for _, old := range stored.RequestHeaders {
			if h.Value == SecretPlaceholder && strings.EqualFold(h.Name, old.Name) {
				c.RequestHeaders[i].Value = old.Value
			}
		}
	}
}

// AuthResponseHeader copies a verifier response header into a var then forwards it
// to the backend: auth_request_set $<Var> $upstream_http_<Upstream>; proxy_set_header <Forward> $<Var>;
type AuthResponseHeader struct {
	Var      string `json:"var"`      // nginx var name without $, e.g. "user"
	Upstream string `json:"upstream"` // upstream header lowercased w/ underscores, e.g. "x_auth_request_user"
	Forward  string `json:"forward"`  // header sent to backend, e.g. "X-User"
}

// CreateAuthProviderRequest is the create payload. ProviderURL may be omitted when
// a container target is supplied (the service resolves it); validation is enforced
// after resolution in the service layer.
type CreateAuthProviderRequest struct {
	Name        string              `json:"name" validate:"required,min=1,max=255"`
	Type        string              `json:"type" validate:"required,oneof=authelia authentik custom"`
	ProviderURL string              `json:"provider_url"`
	Config      *AuthProviderConfig `json:"config,omitempty"`
	TimeoutMs   *int                `json:"timeout_ms,omitempty"`
	Enabled     *bool               `json:"enabled,omitempty"`
	// Docker-container target (#181); when ContainerName is set the service resolves
	// ProviderURL from the container's IP.
	ContainerName    *string `json:"container_name,omitempty"`
	ContainerNetwork *string `json:"container_network,omitempty"`
	ContainerPort    *int    `json:"container_port,omitempty"`
	ContainerScheme  *string `json:"container_scheme,omitempty"`
}

// UpdateAuthProviderRequest is a partial update payload.
type UpdateAuthProviderRequest struct {
	Name        *string             `json:"name,omitempty"`
	Type        *string             `json:"type,omitempty"`
	ProviderURL *string             `json:"provider_url,omitempty"`
	Config      *AuthProviderConfig `json:"config,omitempty"`
	TimeoutMs   *int                `json:"timeout_ms,omitempty"`
	Enabled     *bool               `json:"enabled,omitempty"`
	// Docker-container target (#181). A nil pointer leaves the field unchanged; an
	// explicit empty ContainerName clears the container binding (back to manual URL).
	ContainerName    *string `json:"container_name,omitempty"`
	ContainerNetwork *string `json:"container_network,omitempty"`
	ContainerPort    *int    `json:"container_port,omitempty"`
	ContainerScheme  *string `json:"container_scheme,omitempty"`
}

// AuthProviderListResponse is the paginated list response.
type AuthProviderListResponse struct {
	Data       []AuthProvider `json:"data"`
	Total      int            `json:"total"`
	Page       int            `json:"page"`
	PerPage    int            `json:"per_page"`
	TotalPages int            `json:"total_pages"`
}
