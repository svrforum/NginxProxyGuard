package model

import "testing"

func TestNginxWords(t *testing.T) {
	for _, s := range []string{"100m", "1h30m", "on", "8.8.8.8", "backend_1", "app.example.com", "[2001:db8::1]", "unix:/run/app.sock", "ECDHE+AES:!aNULL", "backend."} {
		if !IsNginxWord(s) || !IsBackendAddress(s) || !IsNginxArgument(s) || ValidateNginxWord("x", s) != nil {
			t.Errorf("%q is refused", s)
		}
	}
	for _, s := range []string{"a b", "a;b", "a; }", "a{", "}", `a"`, "a'", `a\`, "a\nb", "a\tb", "a b", "#a", "a\x00"} {
		if IsNginxWord(s) || IsBackendAddress(s) || ValidateNginxWord("x", s) == nil {
			t.Errorf("%q passes for one word", s)
		}
	}
	if IsNginxWord("") || IsBackendAddress("") || ValidateNginxWord("x", "") != nil {
		t.Error("an empty value stands for the default, and is no address")
	}
	if ValidateNginxWord("x", " 10g\t") != nil {
		t.Error("nginx skips the spaces around a value, and so does the check")
	}
	if IsBackendAddress("-o/etc/nginx/nginx.conf") {
		t.Error("an option passes for an address")
	}
	for s, want := range map[string]bool{`"a b"`: true, "'10m'": true, `$scheme://$http_host$request_uri`: true, `"a`: false, `"a" b`: false, "a b": false, `a\`: false, "a;": false, `"a"; x`: false} {
		if IsNginxArgument(s) != want {
			t.Errorf("IsNginxArgument(%q) = %v", s, !want)
		}
	}
}

// The panel sends the stored values of a provider back with every save, and the
// paths of a host are checked with every save of the host.
func TestAuthProviderValuesThatWorkCanBeSaved(t *testing.T) {
	c := AuthProviderConfig{VerifyPath: "/oauth2/auth", PublicPaths: []string{"/oauth2/", "/"}, SigninRedirect: "/oauth2/sign_in?rd=$scheme://$host$request_uri ",
		RequestHeaders: []AuthHeader{{Name: "X-Host", Value: " $host "}, {Name: "X-Key", Value: `"a key"`}, {Name: "X-None"}}}
	if err := c.Validate("custom"); err != nil {
		t.Error(err)
	}
	for path, ok := range map[string]bool{"/": true, "/api": true, `/\.well-known/`: true, `/a"b`: true, `/api\`: false, "/a b": false, "/a;": false, "api": false, "": false} {
		if (ValidateAuthBypassPath(path) == nil) != ok {
			t.Errorf("path %q: allowed = %v", path, !ok)
		}
	}
	for _, redirect := range []string{"/a b", `/a\`, `"/a`, "/a;"} {
		if (&AuthProviderConfig{SigninRedirect: redirect}).Validate("custom") == nil {
			t.Errorf("redirect %q passes", redirect)
		}
	}
}

func TestValidateGlobalSettingsWords(t *testing.T) {
	custom := "server { listen 9; }"
	ok := UpdateGlobalSettingsRequest{GzipTypes: "text/plain\napplication/json", Resolver: "8.8.8.8 [2001:db8::1] valid=300s", SSLCiphers: "ECDHE+AES:!aNULL", ProxyBuffers: "8 32k", CustomHTTPConfig: &custom}
	if err := ValidateGlobalSettingsWords(&ok, nil); err != nil {
		t.Error(err)
	}
	size := "10m;"
	for _, req := range []UpdateGlobalSettingsRequest{{SSLCiphers: "HIGH; server { listen 9; }"}, {Resolver: "8.8.8.8;\nlisten 9"}, {GzipTypes: `text/plain "`}, {LimitReqZoneSize: &size}} {
		if ValidateGlobalSettingsWords(&req, nil) == nil {
			t.Errorf("%+v passes", req)
		}
	}
	quoted := UpdateGlobalSettingsRequest{SSLCiphers: "'HIGH:!aNULL'"}
	if ValidateGlobalSettingsWords(&quoted, nil) == nil || ValidateGlobalSettingsWords(&quoted, &GlobalSettings{SSLCiphers: "'HIGH:!aNULL'"}) != nil {
		t.Error("a new value with quotes is refused, the stored one comes back unchanged")
	}
}
