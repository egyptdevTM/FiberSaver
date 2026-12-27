package dashboard

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"os/exec"
	"strings"
	"testing"

	"github.com/egyptdevTM/FiberSaver/internal/ipc"
)

func TestDashboardAuthAndHostGuard(t *testing.T) {
	srv, err := New(func(_ context.Context) (ipc.Response, ipc.Response, error) {
		return ipc.Response{
				OK: true,
				Status: &ipc.StatusPayload{
					Version: "0.8.0-dev",
					Savings: &ipc.SavingsPayload{DNSBlockedCount: 12, TotalSavedEstBytes: 184320},
				},
			},
			ipc.Response{OK: true, TopProcesses: []ipc.TopProcessEntry{{PID: 100, Name: "chrome.exe", RxBytes: 5000}}},
			nil
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	launchURL, err := srv.Start(ctx)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}

	// Missing token must fail closed with 401 on API endpoints.
	base := "http://" + srv.addr
	res, err := http.Get(base + "/api/status")
	if err != nil {
		t.Fatalf("GET unauth /api/status: %v", err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauth /api/status status = %d, want 401", res.StatusCode)
	}

	// Cookie-only bearer token must be rejected on /api/* (cross-port localhost cookie defense).
	ckReq, _ := http.NewRequest(http.MethodGet, base+"/api/status", nil)
	ckReq.AddCookie(&http.Cookie{Name: tokenCookieName, Value: srv.token})
	res, err = http.DefaultClient.Do(ckReq)
	if err != nil {
		t.Fatalf("GET cookie /api/status: %v", err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("cookie-only /api/status status = %d, want 401", res.StatusCode)
	}

	// Static HTML shell serves 200 with CSP and does not expose bearer token in body or cookies.
	res, err = http.Get(base + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET / status = %d, want 200", res.StatusCode)
	}
	if len(res.Cookies()) != 0 {
		t.Fatalf("GET / unexpectedly set cookies: %+v", res.Cookies())
	}
	csp := res.Header.Get("Content-Security-Policy")
	if !strings.Contains(csp, "default-src 'self'") || !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Fatalf("missing CSP directives: %q", csp)
	}

	// Legacy ?t= launch URL migrates via 303 to fragment /#t= without setting a bearer cookie.
	noRedirectClient := &http.Client{
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	redirRes, err := noRedirectClient.Get(base + "/?t=" + srv.token)
	if err != nil {
		t.Fatalf("GET legacy /?t= (no redirect): %v", err)
	}
	_ = redirRes.Body.Close()
	if redirRes.StatusCode != http.StatusSeeOther || redirRes.Header.Get("Location") != "/#t="+srv.token {
		t.Fatalf("legacy /?t= = (%d, %q), want (303, /#t=<token>)", redirRes.StatusCode, redirRes.Header.Get("Location"))
	}
	if len(redirRes.Cookies()) != 0 {
		t.Fatalf("legacy /?t= unexpectedly set cookies: %+v", redirRes.Cookies())
	}

	// Launch URL uses fragment (#t=) and header auth works on /api/status.
	if !strings.Contains(launchURL, "/#t="+srv.token) {
		t.Fatalf("launchURL = %q, want fragment /#t=<token>", launchURL)
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookiejar.New: %v", err)
	}
	client := &http.Client{Jar: jar}
	hdrReq, _ := http.NewRequest(http.MethodGet, base+"/api/status", nil)
	hdrReq.Header.Set("X-FiberSaver-Token", srv.token)
	res, err = client.Do(hdrReq)
	if err != nil {
		t.Fatalf("GET header /api/status: %v", err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("header /api/status = %d, want 200", res.StatusCode)
	}

	// Non-GET/HEAD on / is rejected with 405.
	postIdx, err := client.Post(base+"/", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("POST /: %v", err)
	}
	_ = postIdx.Body.Close()
	if postIdx.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST / status = %d, want 405", postIdx.StatusCode)
	}

	// Foreign Host header must be blocked (anti-DNS-rebinding).
	req, _ := http.NewRequest(http.MethodGet, base+"/api/status?t="+srv.token, nil)
	req.Host = "evil.example"
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET evil host: %v", err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("foreign Host status = %d, want 403", res.StatusCode)
	}

	// Query-string ?t= must be rejected on /api/* (header X-FiberSaver-Token only).
	res, err = http.Get(base + "/api/status?t=" + srv.token)
	if err != nil {
		t.Fatalf("GET query /api/status: %v", err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("query ?t= /api/status = %d, want 401", res.StatusCode)
	}

	authedPost := func(path, body string) *http.Response {
		t.Helper()
		r, _ := http.NewRequest(http.MethodPost, base+path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-FiberSaver-Token", srv.token)
		resp, doErr := http.DefaultClient.Do(r)
		if doErr != nil {
			t.Fatalf("POST %s: %v", path, doErr)
		}
		return resp
	}

	// Custom quota cap POST works when authorized and rejects bad input.
	var gotCap float64
	srv.SetCapSetter(func(_ context.Context, capGB float64) (ipc.Response, error) {
		gotCap = capGB
		return ipc.Response{OK: true}, nil
	})
	res = authedPost("/api/cap", `{"cap_gb":320}`)
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK || gotCap != 320 {
		t.Fatalf("POST /api/cap = (%d, %.1f), want (200, 320.0)", res.StatusCode, gotCap)
	}

	// Custom renewal day POST validates 1..31 and forwards valid value.
	var gotDay int
	srv.SetRenewalSetter(func(_ context.Context, day int) (ipc.Response, error) {
		gotDay = day
		return ipc.Response{OK: true}, nil
	})
	res = authedPost("/api/renewal", `{"renewal_day":15}`)
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK || gotDay != 15 {
		t.Fatalf("POST /api/renewal = (%d, %d), want (200, 15)", res.StatusCode, gotDay)
	}
	res = authedPost("/api/renewal", `{"renewal_day":32}`)
	_ = res.Body.Close()
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid POST /api/renewal status = %d, want 400", res.StatusCode)
	}

	// max-saver profile and approve-host endpoints.
	var gotProf string
	srv.SetProfileSetter(func(_ context.Context, prof string) (ipc.Response, error) {
		gotProf = prof
		return ipc.Response{OK: true}, nil
	})
	res = authedPost("/api/profile", `{"profile":"max-saver"}`)
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK || gotProf != "max-saver" {
		t.Fatalf("POST /api/profile = (%d, %q), want (200, max-saver)", res.StatusCode, gotProf)
	}

	var gotHost string
	srv.SetApproveHostSetter(func(_ context.Context, host string) (ipc.Response, error) {
		gotHost = host
		return ipc.Response{OK: true}, nil
	})
	res = authedPost("/api/approve-host", `{"host":"video.example.org"}`)
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK || gotHost != "video.example.org" {
		t.Fatalf("POST /api/approve-host = (%d, %q), want (200, video.example.org)", res.StatusCode, gotHost)
	}

	// Family Router DNS toggle passes through /api/toggle cleanly.
	var gotCmd string
	var gotVal bool
	srv.SetToggleSetter(func(_ context.Context, cmd string, on bool) (ipc.Response, error) {
		gotCmd = cmd
		gotVal = on
		return ipc.Response{OK: true}, nil
	})
	res = authedPost("/api/toggle", `{"cmd":"set_lan_dns","value":true}`)
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK || gotCmd != "set_lan_dns" || !gotVal {
		t.Fatalf("POST /api/toggle set_lan_dns = (%d, %q, %v), want (200, set_lan_dns, true)", res.StatusCode, gotCmd, gotVal)
	}

	// Service last_error must render inside #errorBanner when statusDot turns red.
	if !strings.Contains(string(uiHTML), "banner.textContent = s.last_error;") {
		t.Fatal("ui.html must render s.last_error in #errorBanner")
	}
}

func TestNormNumThousandsAndDecimals(t *testing.T) {
	nodePath, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	html := string(uiHTML)
	start := strings.Index(html, "function normNum(s) {")
	if start < 0 {
		t.Fatal("normNum not found in uiHTML")
	}
	end := strings.Index(html[start:], "\n}")
	if end < 0 {
		t.Fatal("normNum closing brace not found in uiHTML")
	}
	fnSrc := html[start : start+end+2]
	script := fnSrc + `
const cases = [
  ["1,000", "1000"],
  ["12,500", "12500"],
  ["1,234,567", "1234567"],
  ["1,5", "1.5"],
  ["150,25", "150.25"],
  ["1,500.75", "1500.75"],
  ["1.500,75", "1500.75"],
  ["1.500", "1.500"],
  ["\u0661\u066C\u0660\u0660\u0660", "1000"],
  ["\u0661\u0665\u0660\u066B\u0665", "150.5"],
  ["\u06F1,\u06F0\u06F0\u06F0", "1000"],
  ["1 000", "1000"],
  ["1,2,3", ""],
  ["12abc", ""],
  ["", ""],
  ["0", "0"],
];
const failed = [];
for (const [inp, want] of cases) {
  const got = normNum(inp);
  if (got !== want) failed.push({ inp, got, want });
}
process.stdout.write(JSON.stringify(failed));
`
	out, err := exec.Command(nodePath, "-e", script).Output()
	if err != nil {
		t.Fatalf("node execution failed: %v", err)
	}
	var failed []struct {
		Inp  string `json:"inp"`
		Got  string `json:"got"`
		Want string `json:"want"`
	}
	if err := json.Unmarshal(out, &failed); err != nil {
		t.Fatalf("decode node output %q: %v", out, err)
	}
	if len(failed) > 0 {
		t.Fatalf("normNum mismatches: %+v", failed)
	}
}
