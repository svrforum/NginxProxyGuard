package service

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"

	"nginx-proxy-guard/internal/model"
	"nginx-proxy-guard/internal/repository"
)

// lastRuleServer is a Cloudflare API whose tunnel ends with rule. It refuses
// every write.
func lastRuleServer(t *testing.T, configSrc, rule string) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPut:
			fmt.Fprint(w, `{"success":false,"errors":[{"code":1056,"message":"try later"}]}`)
		case strings.HasSuffix(r.URL.Path, "/configurations"):
			fmt.Fprintf(w, `{"success":true,"result":{"config":{"ingress":[%s]},"version":1}}`, rule)
		default:
			fmt.Fprintf(w, `{"success":true,"result":{"id":%q,"config_src":%q}}`, tunA, configSrc)
		}
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// The reasons the tunnel page words itself carry a code and what they are
// about, next to the sentence API clients know.
func TestTunnelReasonsAreCoded(t *testing.T) {
	const ours = "https://localhost:8443"
	managed := model.CloudflareTunnel{Mode: "managed", Token: tokenFor(t, tunA), APIToken: apiT, CatchallEnabled: true}
	switchedOff := managed
	switchedOff.Mode, switchedOff.CatchallEnabled, switchedOff.CatchallAppliedService = "token", false, ours
	tokensGone := switchedOff
	tokensGone.Token, tokensGone.APIToken = "", ""

	for name, tc := range map[string]struct {
		tunnel          model.CloudflareTunnel
		configSrc, rule string
		want            model.TunnelStatus // CatchallDetail: a part of it
	}{
		"somebody else's last rule": {managed, "cloudflare", `{"service":"http://192.0.2.10:8080"}`, model.TunnelStatus{
			CatchallState: CatchallConflict, CatchallCode: "last_rule_foreign", CatchallValue: "http://192.0.2.10:8080",
			CatchallDetail: "the tunnel's last ingress rule is managed by someone else (http://192.0.2.10:8080); NPG will not overwrite it."}},
		"a last rule with a hostname": {managed, "cloudflare", `{"hostname":"a.example.com","service":"http://192.0.2.10"}`, model.TunnelStatus{
			CatchallState: CatchallInvalidRemote, CatchallCode: "last_rule_hostname",
			CatchallDetail: "the tunnel's last ingress rule carries a hostname"}},
		"a last rule that is no rule": {managed, "cloudflare", `7`, model.TunnelStatus{
			CatchallState: CatchallInvalidRemote, CatchallCode: "last_rule_unreadable",
			CatchallValue:  "json: cannot unmarshal number into Go value of type service.ingressRuleView",
			CatchallDetail: "the tunnel's last ingress rule could not be parsed: json: "}},
		"a tunnel set up in a file": {managed, "local", `{"service":"http_status:404"}`, model.TunnelStatus{
			CatchallState: CatchallUnreachable, CatchallCode: "locally_managed",
			CatchallDetail: "invalid tunnel configuration: this tunnel is locally managed (config_src=local)"}},
		"our rule stays, Cloudflare refuses": {switchedOff, "cloudflare", `{"service":"` + ours + `"}`, model.TunnelStatus{
			CatchallState: CatchallUnreachable, CatchallCode: "cleanup_failed",
			CatchallValue:  "the Cloudflare API refused the request (HTTP 200) — 1056: try later",
			CatchallDetail: "NPG's catch-all rule could not be removed yet: the Cloudflare API refused"}},
		"our rule stays, the tokens are gone": {tokensGone, "cloudflare", ``, model.TunnelStatus{
			CatchallState: CatchallUnreachable, CatchallCode: "cleanup_no_credentials",
			CatchallDetail: "NPG's catch-all rule may still be set on the tunnel"}},
	} {
		svc := NewCloudflareTunnelService(nil, stubNginx{})
		svc.cf.apiBase = lastRuleServer(t, tc.configSrc, tc.rule)
		err := svc.convergeCatchallLocked(context.Background(), &tc.tunnel)
		if (err != nil) != (tc.configSrc == "local") {
			t.Errorf("%s: error %v", name, err)
		}
		var got model.TunnelStatus
		svc.attachCatchallStatus(&got, &tc.tunnel)
		if !strings.HasPrefix(got.CatchallDetail, tc.want.CatchallDetail) {
			t.Errorf("%s: detail %q, want %q...", name, got.CatchallDetail, tc.want.CatchallDetail)
		}
		got.CatchallDetail = tc.want.CatchallDetail
		if got != tc.want {
			t.Errorf("%s: status %+v, want %+v", name, got, tc.want)
		}
	}
}

// The status is read again every minute. The reason stays: a badge that says
// "Cloudflare settings error" alone tells nobody what to mend.
func TestTunnelReasonSurvivesARefresh(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	for rule, want := range map[string]string{
		`{"hostname":"a.example.com","service":"http://192.0.2.10"}`: `{"state":"","connections":0,"catchall_state":"invalid_remote","catchall_detail":"` +
			errLastRuleHostname.Error() + `","catchall_code":"last_rule_hostname"}`,
		`{"service":"http://192.0.2.10"}`: `{"state":"","connections":0,"catchall_state":"conflict","catchall_detail":"the tunnel's last ingress rule is managed by someone else (http://192.0.2.10)",` +
			`"catchall_code":"last_rule_foreign","catchall_value":"http://192.0.2.10"}`,
	} {
		mock.ExpectQuery(`FROM cloudflare_tunnel`).WillReturnRows(sqlmock.NewRows(
			[]string{"id", "enabled", "token", "mode", "api_token", "catchall_enabled", "catchall_applied_service", "created_at", "updated_at"}).
			AddRow("1", true, tokenFor(t, tunA), "managed", apiT, true, "", time.Now(), time.Now()))
		svc := NewCloudflareTunnelService(repository.NewCloudflareTunnelRepository(db), stubNginx{})
		svc.cf.apiBase = lastRuleServer(t, "cloudflare", rule)
		svc.refreshCatchallStatus(context.Background())

		var st model.TunnelStatus
		svc.attachCatchallStatus(&st, &model.CloudflareTunnel{Mode: "managed"})
		if got, _ := json.Marshal(st); string(got) != want {
			t.Errorf("status %s, want %s", got, want)
		}
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Error(err)
	}
}
