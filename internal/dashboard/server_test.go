package dashboard

import (
	"context"
	"net/http"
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

	// Missing token must fail closed with 401.
	base := "http://" + srv.addr
	res, err := http.Get(base + "/")
	if err != nil {
		t.Fatalf("GET unauth /: %v", err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauth / status = %d, want 401", res.StatusCode)
	}

	// Valid tokenized launch URL succeeds and sets CSP header.
	res, err = http.Get(launchURL)
	if err != nil {
		t.Fatalf("GET auth /: %v", err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("auth / status = %d, want 200", res.StatusCode)
	}
	if !strings.Contains(res.Header.Get("Content-Security-Policy"), "default-src 'self'") {
		t.Fatalf("missing CSP header: %q", res.Header.Get("Content-Security-Policy"))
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

	// Authorized API call succeeds.
	res, err = http.Get(base + "/api/status?t=" + srv.token)
	if err != nil {
		t.Fatalf("GET /api/status: %v", err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("auth /api/status = %d, want 200", res.StatusCode)
	}

	// Custom quota cap POST works when authorized and rejects bad input.
	var gotCap float64
	srv.SetCapSetter(func(_ context.Context, capGB float64) (ipc.Response, error) {
		gotCap = capGB
		return ipc.Response{OK: true}, nil
	})
	res, err = http.Post(base+"/api/cap?t="+srv.token, "application/json", strings.NewReader(`{"cap_gb":320}`))
	if err != nil {
		t.Fatalf("POST /api/cap: %v", err)
	}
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
	res, err = http.Post(base+"/api/renewal?t="+srv.token, "application/json", strings.NewReader(`{"renewal_day":15}`))
	if err != nil {
		t.Fatalf("POST /api/renewal: %v", err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK || gotDay != 15 {
		t.Fatalf("POST /api/renewal = (%d, %d), want (200, 15)", res.StatusCode, gotDay)
	}
	res, err = http.Post(base+"/api/renewal?t="+srv.token, "application/json", strings.NewReader(`{"renewal_day":32}`))
	if err != nil {
		t.Fatalf("POST /api/renewal invalid: %v", err)
	}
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
	res, err = http.Post(base+"/api/profile?t="+srv.token, "application/json", strings.NewReader(`{"profile":"max-saver"}`))
	if err != nil {
		t.Fatalf("POST /api/profile: %v", err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK || gotProf != "max-saver" {
		t.Fatalf("POST /api/profile = (%d, %q), want (200, max-saver)", res.StatusCode, gotProf)
	}

	var gotHost string
	srv.SetApproveHostSetter(func(_ context.Context, host string) (ipc.Response, error) {
		gotHost = host
		return ipc.Response{OK: true}, nil
	})
	res, err = http.Post(base+"/api/approve-host?t="+srv.token, "application/json", strings.NewReader(`{"host":"video.example.org"}`))
	if err != nil {
		t.Fatalf("POST /api/approve-host: %v", err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK || gotHost != "video.example.org" {
		t.Fatalf("POST /api/approve-host = (%d, %q), want (200, video.example.org)", res.StatusCode, gotHost)
	}
}
