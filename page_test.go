package licensekit_test

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/aqobadi/licensekit"
	"github.com/aqobadi/licensekit/licensekittest"
)

func form(h http.Handler, values url.Values) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", "/", strings.NewReader(values.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func get(h http.Handler, path string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
	return w
}

func TestPage(t *testing.T) {
	iss := licensekittest.New(t, "moro-ai")
	lic := iss.Open(t, licensekit.Config{})
	h := lic.Handler(licensekit.PageOptions{Name: "Moro AI", Support: "Email help@example.com"})

	w := get(h, "/")
	body := w.Body.String()
	if w.Code != 200 || !strings.Contains(body, "Not activated") || !strings.Contains(body, "help@example.com") ||
		strings.Contains(body, "<script") || !strings.Contains(body, `value="activate"`) || strings.Contains(body, "<details") {
		t.Fatalf("%d\n%s", w.Code, body)
	}
	if w = get(h, "/license.css"); w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/css") {
		t.Fatal("stylesheet")
	}
	// A typo is reported with its group.
	if w = form(h, url.Values{"action": {"activate"}, "code": {"0000-0000-0000-0000-0000-0001"}}); w.Code != 422 || !strings.Contains(w.Body.String(), "typo") {
		t.Fatalf("%d\n%s", w.Code, w.Body)
	}
	// Activate with a license key; then the key box moves behind "Use another license key".
	key := iss.NewKey(licensekittest.Terms{Expires: time.Now().AddDate(1, 0, 0)})
	w = form(h, url.Values{"action": {"activate"}, "code": {key}})
	if body := w.Body.String(); w.Code != 200 || !strings.Contains(body, "Activated.") || !strings.Contains(body, "Use another license key") {
		t.Fatalf("%d\n%s", w.Code, body)
	}
	if lic.Status().State != licensekit.Active {
		t.Fatal("not active")
	}
	// Unknown actions and cross-site posts are refused.
	if w = form(h, url.Values{"action": {"deactivate"}}); w.Code != 422 || lic.Status().State != licensekit.Active {
		t.Fatalf("unknown action: %d", w.Code)
	}
	r := httptest.NewRequest("POST", "/", strings.NewReader("action=activate&code="+url.QueryEscape(key)))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Sec-Fetch-Site", "cross-site")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatalf("cross-site post: %d", w.Code)
	}
}

// A key in use on another computer offers Move here; the old computer then
// shows that the license moved.
func TestPageMoveHere(t *testing.T) {
	iss := licensekittest.New(t, "moro-ai")
	old := iss.Open(t, licensekit.Config{})
	key := iss.NewKey(licensekittest.Terms{Expires: time.Now().AddDate(1, 0, 0)})
	if err := old.Activate(t.Context(), key); err != nil {
		t.Fatal(err)
	}
	h := iss.Open(t, licensekit.Config{}).Handler(licensekit.PageOptions{})
	w := form(h, url.Values{"action": {"activate"}, "code": {key}})
	if body := w.Body.String(); w.Code != 422 || !strings.Contains(body, "Move to this computer") || !strings.Contains(body, `value="`+key+`"`) ||
		strings.Contains(body, `value="activate"`) {
		t.Fatalf("%d\n%s", w.Code, body)
	}
	if w = form(h, url.Values{"action": {"move"}, "code": {key}}); w.Code != 200 || !strings.Contains(w.Body.String(), "Moved to this computer.") {
		t.Fatalf("%d\n%s", w.Code, w.Body)
	}
	if err := old.CheckIn(t.Context()); err != nil {
		t.Fatal(err)
	}
	if body := get(old.Handler(licensekit.PageOptions{}), "/").Body.String(); !strings.Contains(body, "moved to another computer") {
		t.Fatalf("old computer page:\n%s", body)
	}
}
