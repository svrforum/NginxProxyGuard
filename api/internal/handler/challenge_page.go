package handler

import (
	"encoding/json"
	"net/http"

	"github.com/labstack/echo/v4"

	"nginx-proxy-guard/internal/model"
	"nginx-proxy-guard/internal/service"
)

// GetChallengePage returns the challenge page HTML (public endpoint)
func (h *ChallengeHandler) GetChallengePage(c echo.Context) error {
	proxyHostID := c.QueryParam("host")
	reason := c.QueryParam("reason")

	if reason == "" {
		reason = "geo_restriction"
	}

	var proxyHostPtr *string
	if proxyHostID != "" {
		proxyHostPtr = &proxyHostID
	}

	data, err := h.svc.GenerateChallengePageData(c.Request().Context(), proxyHostPtr, reason)
	if err != nil {
		if err == service.ErrChallengeDisabled {
			return c.HTML(http.StatusForbidden, `<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><title>Blocked</title></head><body>`+
				`<div lang="ko"><h1>차단되었습니다</h1><p>이 사이트의 보안 설정이 이 요청을 막았습니다.</p></div>`+
				`<h1>Blocked</h1><p>The security settings of this site stopped this request.</p></body></html>`)
		}
		return c.HTML(http.StatusInternalServerError, `<!DOCTYPE html><html><head><title>Error</title></head><body><h1>Error</h1><p>An error occurred.</p></body></html>`)
	}

	// Return challenge page HTML
	html := generateChallengePageHTML(data)
	return c.HTML(http.StatusOK, html)
}

// generateChallengePageHTML generates the HTML for challenge page with i18n support
func generateChallengePageHTML(data map[string]interface{}) string {
	siteKey := data["site_key"].(string)
	challengeType := data["challenge_type"].(string)
	theme := data["theme"].(string)
	reason := data["reason"].(string)

	// The operator's own title and message show in every language. The script
	// gets them as JSON, which is safe inside <script>: json.Marshal escapes
	// <, > and &. An empty one leaves the built-in text of the visitor's
	// language; until the script runs that is the English one.
	pageTitle, pageMessage := data["page_title"].(string), data["page_message"].(string)
	ownTexts, _ := json.Marshal(map[string]string{"title": pageTitle, "message": pageMessage})
	if pageTitle == "" {
		pageTitle = model.DefaultChallengePageTitle
	}
	if pageMessage == "" {
		pageMessage = model.DefaultChallengePageMessage
	}

	proxyHostID := ""
	if v, ok := data["proxy_host_id"].(*string); ok && v != nil {
		proxyHostID = *v
	}

	// Admin-configured default language ('auto' | 'ko' | 'en'). Resolved by the
	// service, falls back to 'auto' when system_settings is unavailable.
	errorPageLanguage := "auto"
	if v, ok := data["error_page_language"].(string); ok && v != "" {
		errorPageLanguage = v
	}

	// Determine script and widget based on challenge type
	// Use escapeHTML to prevent XSS attacks from malicious siteKey values
	var captchaScript, captchaWidget string
	safeSiteKey := escapeHTML(siteKey)
	safeTheme := escapeHTML(theme)

	switch challengeType {
	case "turnstile":
		captchaScript = `<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>`
		captchaWidget = `<div class="cf-turnstile" data-sitekey="` + safeSiteKey + `" data-theme="` + safeTheme + `" data-callback="onCaptchaSuccess"></div>`
	case "recaptcha_v3":
		captchaScript = `<script src="https://www.google.com/recaptcha/api.js?render=` + safeSiteKey + `"></script>`
		captchaWidget = `<div id="recaptcha-v3-notice" data-i18n="verifying"></div>`
	default: // recaptcha_v2
		captchaScript = `<script src="https://www.google.com/recaptcha/api.js" async defer></script>`
		captchaWidget = `<div class="g-recaptcha" data-sitekey="` + safeSiteKey + `" data-theme="` + safeTheme + `" data-callback="onCaptchaSuccess"></div>`
	}

	// Determine initial lang attribute for the HTML tag based on admin setting.
	// JavaScript will override this when the page loads, but this ensures
	// correct metadata for screen readers and crawlers that don't run JS.
	htmlLang := "en"
	if errorPageLanguage == "ko" {
		htmlLang = "ko"
	}

	// The page is drawn in the theme the admin chose for the CAPTCHA widget,
	// not the visitor's system theme: the widget follows the same setting.
	colorScheme := "light"
	if theme == "dark" {
		colorScheme = "dark"
	}

	return `<!DOCTYPE html>
<html lang="` + htmlLang + `">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta name="color-scheme" content="` + colorScheme + `">
    <title>` + escapeHTML(pageTitle) + ` - Nginx Proxy Guard</title>
    <link rel="icon" type="image/x-icon" href="/favicon.ico">
    ` + captchaScript + `
    <style>
        /* Tokens copied from ui/src/index.css (light :root, dark .dark). */
        :root {
` + challengePageTokens(theme) + `
        }
        * { box-sizing: border-box; }
        html { -webkit-text-size-adjust: 100%; text-size-adjust: 100%; }
        body {
            margin: 0;
            min-height: 100vh;
            min-height: 100dvh;
            display: flex;
            flex-direction: column;
            align-items: center;
            justify-content: center;
            gap: 24px;
            padding: 24px;
            background: var(--bg-page);
            color: var(--text-fg);
            font-family: Pretendard, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Apple SD Gothic Neo", "Malgun Gothic", "Noto Sans KR", sans-serif;
            font-size: 15px;
            line-height: 1.55;
            word-break: keep-all;
            overflow-wrap: break-word;
            -webkit-font-smoothing: antialiased;
        }
        /* The provider widget is 300-304px wide: below 352px the page gives up
           side padding so the card (and the widget row) stays that wide. */
        @media (max-width: 351px) { body { padding-left: 8px; padding-right: 8px; } }
        .container, .footer { width: 100%; max-width: 420px; }
        .container {
            padding: 24px;
            border: 1px solid transparent;
            border-radius: 20px;
            background: var(--bg-surface);
            text-align: center;
        }
        .logo {
            display: flex;
            align-items: center;
            justify-content: center;
            width: 56px;
            height: 56px;
            margin: 0 auto 16px;
            border-radius: 50%;
            background: var(--bg-accent-subtle);
            color: var(--text-accent);
        }
        .logo svg { display: block; width: 28px; height: 28px; }
        .brand { margin: 0 0 4px; font-size: 13px; font-weight: 600; line-height: 1.45; color: var(--text-fg-subtle); }
        h1 {
            margin: 0;
            font-size: 24px;
            font-weight: 700;
            line-height: 1.25;
            letter-spacing: -0.02em;
            color: var(--text-fg);
            text-wrap: balance;
        }
        p.message { margin: 8px 0 0; color: var(--text-fg-muted); text-wrap: balance; white-space: pre-line; }
        /* Runs edge to edge of the card, so a 304px widget fits a 304px card. */
        .widget { display: flex; justify-content: center; margin: 24px -24px 0; }
        #recaptcha-v3-notice { padding: 0 24px; font-size: 13px; line-height: 1.5; color: var(--text-fg-muted); }
        .loading { display: none; margin-top: 16px; }
        .spinner {
            width: 24px;
            height: 24px;
            margin: 0 auto;
            border: 2px solid var(--bg-well-on-surface);
            border-top-color: var(--bg-accent);
            border-radius: 50%;
            animation: spin 1s linear infinite;
        }
        @keyframes spin { to { transform: rotate(360deg); } }
        @media (prefers-reduced-motion: reduce) { .spinner { animation: none; } }
        .error {
            display: none;
            margin-top: 16px;
            padding: 12px 16px;
            border-radius: 12px;
            background: var(--bg-danger-subtle);
            color: var(--text-danger);
            font-size: 13px;
            line-height: 1.5;
        }
        .success { display: none; margin-top: 16px; font-size: 13px; font-weight: 600; line-height: 1.5; color: var(--text-success); }
        .manual-link { display: none; margin-top: 12px; font-size: 13px; line-height: 1.5; }
        .manual-link a { border-radius: 4px; color: var(--text-accent); text-decoration: underline; text-underline-offset: 2px; }
        @media (min-width: 640px) {
            .container { padding: 32px; }
            .widget { margin-left: -32px; margin-right: -32px; }
            #recaptcha-v3-notice { padding: 0 32px; }
        }
        .footer { font-size: 12px; line-height: 1.45; color: var(--text-fg-subtle); text-align: center; }
        .footer p { margin: 0; }
        .lang-switch { display: flex; justify-content: center; gap: 4px; margin-top: 8px; }
        .lang-switch button {
            min-height: 32px;
            padding: 0 10px;
            border: 0;
            border-radius: 8px;
            background: transparent;
            color: var(--text-fg-subtle);
            font: inherit;
            font-size: 13px;
            cursor: pointer;
        }
        .lang-switch button:hover { color: var(--text-fg); }
        .lang-switch button[aria-pressed="true"] { color: var(--text-fg); font-weight: 600; }
        .manual-link a:focus-visible, .lang-switch button:focus-visible { outline: 2px solid var(--focus-ring); outline-offset: 2px; }
    </style>
</head>
<body>
    <main class="container">
        <div class="logo">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">
                <path d="M12 3l8 3v6c0 4.5-3.2 8-8 9-4.8-1-8-4.5-8-9V6l8-3z"/>
                <path d="M9 12l2 2 4-4"/>
            </svg>
        </div>
        <p class="brand">Nginx Proxy Guard</p>
        <h1 id="title">` + escapeHTML(pageTitle) + `</h1>
        <p class="message" id="message">` + escapeHTML(pageMessage) + `</p>

        <div class="widget">` + captchaWidget + `</div>

        <div class="loading"><div class="spinner"></div></div>
        <div class="error" id="error"></div>
        <div class="success" id="success"></div>
        <div class="manual-link" id="manual-link"><a id="manual-link-a" href="/"></a></div>
    </main>

    <footer class="footer">
        <p><span id="footer-text"></span></p>
        <div class="lang-switch">
            <button type="button" onclick="setLang('ko')" id="lang-ko" aria-pressed="false">한국어</button>
            <button type="button" onclick="setLang('en')" id="lang-en" aria-pressed="false">English</button>
        </div>
    </footer>

    <script>
        const proxyHostId = '` + escapeJS(proxyHostID) + `';
        const reason = '` + escapeJS(reason) + `';
        const challengeType = '` + escapeJS(challengeType) + `';

        // i18n translations
        const i18n = {
            ko: {
                title: '사람인지 확인합니다',
                message: '계속하려면 아래 확인을 마치세요.',
                verifying: '확인하는 중…',
                success: '확인했습니다. 이동하는 중…',
                error: '확인하지 못했습니다. 다시 시도하세요.',
                networkError: '서버에 연결할 수 없습니다. 잠시 후 다시 시도하세요.',
                footer: '자동 프로그램의 접속을 막기 위한 확인입니다.',
                manualRedirect: '저절로 넘어가지 않으면 여기를 누르세요'
            },
            en: {
                title: 'Are you human?',
                message: 'Complete the check below to continue.',
                verifying: 'Checking…',
                success: 'Done. Taking you to the site…',
                error: 'That did not work. Try again.',
                networkError: 'Cannot reach the server. Try again in a moment.',
                footer: 'This check keeps automated programs out.',
                manualRedirect: 'Click here if nothing happens'
            }
        };

        // The operator's own title and message, '' for the built-in ones.
        const ownTexts = ` + string(ownTexts) + `;

        // Admin-configured global default ('auto' | 'ko' | 'en'), injected by the server.
        const adminDefaultLang = '` + escapeJS(errorPageLanguage) + `';

        // Resolve language using the same priority as /403.html:
        //   1. Visitor's explicit click (localStorage)
        //   2. Admin-configured global default (if not 'auto')
        //   3. Browser language, with English fallback for unsupported locales
        function detectLang() {
            // UI Settings writes 'npg_language'; legacy 'npg_lang' kept for back-compat
            const saved = localStorage.getItem('npg_language') || localStorage.getItem('npg_lang');
            if (saved && i18n[saved]) return saved;
            if (i18n[adminDefaultLang]) return adminDefaultLang;
            const browserLang = navigator.language.split('-')[0];
            return i18n[browserLang] ? browserLang : 'en';
        }

        let currentLang = detectLang();

        function setLang(lang) {
            currentLang = lang;
            localStorage.setItem('npg_language', lang);
            document.documentElement.lang = lang;
            updateTexts();
            document.querySelectorAll('.lang-switch button').forEach(btn => {
                btn.classList.remove('active');
                btn.setAttribute('aria-pressed', 'false');
            });
            document.getElementById('lang-' + lang).classList.add('active');
            document.getElementById('lang-' + lang).setAttribute('aria-pressed', 'true');
        }

        function t(key) {
            return ownTexts[key] || i18n[currentLang][key] || i18n['en'][key] || key;
        }

        function updateTexts() {
            document.title = t('title') + ' - Nginx Proxy Guard';
            document.getElementById('title').textContent = t('title');
            document.getElementById('message').textContent = t('message');
            document.getElementById('footer-text').textContent = t('footer');
            document.getElementById('success').textContent = t('success');
            const v3Notice = document.getElementById('recaptcha-v3-notice');
            if (v3Notice) v3Notice.textContent = t('verifying');
        }

        // Initialize
        document.documentElement.lang = currentLang;
        updateTexts();
        document.getElementById('lang-' + currentLang).classList.add('active');
        document.getElementById('lang-' + currentLang).setAttribute('aria-pressed', 'true');

        function showError(msg) {
            document.getElementById('error').textContent = msg || t('error');
            document.getElementById('error').style.display = 'block';
            document.querySelector('.loading').style.display = 'none';
        }

        function showSuccess() {
            document.getElementById('success').textContent = t('success');
            document.getElementById('success').style.display = 'block';
            document.querySelector('.loading').style.display = 'none';
        }

        function showLoading() {
            document.querySelector('.loading').style.display = 'block';
            document.getElementById('error').style.display = 'none';
        }

        function getReturnUrl() {
            const search = window.location.search;
            const returnIdx = search.indexOf('return=');
            let url = returnIdx !== -1 ? search.substring(returnIdx + 7) : '/';
            try { url = decodeURIComponent(url); } catch(e) {}
            return url;
        }

        // Form-based verification: submits a real HTML form POST so the server
        // sets the cookie via Set-Cookie header and redirects with 302.
        // This is used as the primary method because it:
        //   1. Works even when browser extensions block fetch() requests
        //   2. Avoids race conditions between fetch and form fallback
        //   3. Lets the server handle cookie + redirect atomically
        function formVerify(token) {
            const form = document.createElement('form');
            form.method = 'POST';
            form.action = '/api/v1/challenge/verify-redirect';
            const fields = {
                token: token,
                proxy_host_id: proxyHostId,
                challenge_reason: reason,
                return_url: getReturnUrl()
            };
            for (const [k, v] of Object.entries(fields)) {
                const input = document.createElement('input');
                input.type = 'hidden';
                input.name = k;
                input.value = v;
                form.appendChild(input);
            }
            document.body.appendChild(form);
            form.submit();
        }

        // Prevent double-submission from CAPTCHA callbacks
        let isVerifying = false;

        function verifyCaptcha(token) {
            if (isVerifying) return;
            isVerifying = true;
            showLoading();
            // Use form POST as the sole verification method.
            // Previous approach tried fetch() first and fell back to form POST,
            // but this caused a race condition: if fetch reached the server and
            // consumed the CAPTCHA token, the form fallback would fail because
            // CAPTCHA providers reject already-used tokens.
            formVerify(token);
        }

        function onCaptchaSuccess(token) {
            verifyCaptcha(token);
        }

        if (challengeType === 'recaptcha_v3') {
            grecaptcha.ready(function() {
                grecaptcha.execute('` + escapeJS(siteKey) + `', {action: 'challenge'}).then(function(token) {
                    verifyCaptcha(token);
                });
            });
        }
    </script>
</body>
</html>`
}

// challengePageTokens returns the custom properties of the page's theme, the
// hex values of ui/src/index.css (light :root, dark .dark) under the same names.
func challengePageTokens(theme string) string {
	if theme == "dark" {
		return `            --bg-page: #0d1116;
            --bg-surface: #171c22;
            --bg-well-on-surface: #0d1116;
            --bg-accent: #096feb;
            --bg-accent-subtle: #152741;
            --bg-danger-subtle: #391919;
            --text-fg: #f2f4f6;
            --text-fg-muted: #b0b6bf;
            --text-fg-subtle: #8b939e;
            --text-accent: #6aa6fe;
            --text-danger: #fa7878;
            --text-success: #56d089;
            --focus-ring: #096feb;`
	}
	return `            --bg-page: #f2f4f6;
            --bg-surface: #ffffff;
            --bg-well-on-surface: #f2f4f6;
            --bg-accent: #096feb;
            --bg-accent-subtle: #f1f6fe;
            --bg-danger-subtle: #fef3f2;
            --text-fg: #171f28;
            --text-fg-muted: #4a5563;
            --text-fg-subtle: #646e7b;
            --text-accent: #005cc9;
            --text-danger: #bc162e;
            --text-success: #007a44;
            --focus-ring: #096feb;`
}
