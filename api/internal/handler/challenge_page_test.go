package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/labstack/echo/v4"

	"nginx-proxy-guard/internal/repository"
	"nginx-proxy-guard/internal/service"
)

// challengePage renders the CAPTCHA page of a global config with this title
// and message.
func challengePage(t *testing.T, enabled bool, title, message string) *httptest.ResponseRecorder {
	t.Helper()
	db, mock := newMockDB(t)
	mock.ExpectQuery(`FROM challenge_configs WHERE proxy_host_id IS NULL`).WillReturnRows(sqlmock.NewRows([]string{
		"id", "proxy_host_id", "enabled", "challenge_type", "site_key", "secret_key", "token_validity", "min_score",
		"apply_to", "page_title", "page_message", "theme", "created_at", "updated_at",
	}).AddRow("1", nil, enabled, "turnstile", "key", "secret", 86400, 0.5, "both", title, message, "light", time.Now(), time.Now()))

	h := NewChallengeHandler(service.NewChallengeService(repository.NewChallengeRepository(db)), nil)
	rec := httptest.NewRecorder()
	if err := h.GetChallengePage(echo.New().NewContext(httptest.NewRequest(http.MethodGet, "/", nil), rec)); err != nil {
		t.Fatal(err)
	}
	return rec
}

func expectInPage(t *testing.T, page string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(page, w) {
			t.Errorf("the page has no %s", w)
		}
	}
}

// A title and message nobody changed are no texts of the operator: the page
// keeps its own, in the visitor's language. That holds for the defaults of
// older versions too, which every stored config carries.
func TestChallengePageKeepsItsOwnTextsForAnUntouchedDefault(t *testing.T) {
	for _, stored := range [][2]string{
		{"", ""},
		{"Security Check", "Please complete the security check to continue."},
		{"Are you human?", "Complete the check below to continue."},
	} {
		page := challengePage(t, true, stored[0], stored[1]).Body.String()
		expectInPage(t, page,
			`const ownTexts = {"message":"","title":""};`,
			`title: '사람인지 확인합니다'`, `title: 'Are you human?'`,
			`<h1 id="title">Are you human?</h1>`,
			`<p class="message" id="message">Complete the check below to continue.</p>`)
	}
}

// The operator's own title and message show in both languages, as text: no
// markup in them reaches the page, neither in the HTML nor in the script.
func TestChallengePageShowsTheOperatorsOwnTexts(t *testing.T) {
	const title = `Kim's "photos" </script><img src=x onerror=alert(1)>`
	page := challengePage(t, true, title, "One moment.\nThen \\o/").Body.String()
	expectInPage(t, page,
		`<title>Kim&#39;s &#34;photos&#34; &lt;/script&gt;&lt;img src=x onerror=alert(1)&gt; - Nginx Proxy Guard</title>`,
		`<h1 id="title">Kim&#39;s &#34;photos&#34; &lt;/script&gt;&lt;img src=x onerror=alert(1)&gt;</h1>`,
		"<p class=\"message\" id=\"message\">One moment.\nThen \\o/</p>",
		`const ownTexts = {"message":"One moment.\nThen \\o/","title":"Kim's \"photos\" \u003c/script\u003e\u003cimg src=x onerror=alert(1)\u003e"};`)
	if strings.Contains(page, "<img") {
		t.Error("the title reached the page as markup")
	}

	// One of the two alone.
	page = challengePage(t, true, "Kim's photos", "Security Check").Body.String()
	expectInPage(t, page, `const ownTexts = {"message":"Security Check","title":"Kim's photos"};`)
}

func TestChallengePageWithoutACaptchaSaysBlocked(t *testing.T) {
	rec := challengePage(t, false, "", "")
	if rec.Code != http.StatusForbidden {
		t.Errorf("status %d, want 403", rec.Code)
	}
	expectInPage(t, rec.Body.String(), `<h1>차단되었습니다</h1>`, `<h1>Blocked</h1>`)
}
