package dashboard

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/egyptdevTM/FiberSaver/internal/ipc"
)

//go:embed ui.html
var uiHTML []byte

const (
	tokenCookieName = "fs_dash_token"
)

// StatusFetcher retrieves live status and top-process lists (typically over Named Pipe IPC).
type StatusFetcher func(ctx context.Context) (ipc.Response, ipc.Response, error)

// Server serves a zero-dependency, token-protected localhost dashboard.
// It uses 0 MB RAM when not started and rejects any non-loopback Host/Origin.
type Server struct {
	token      string
	fetch      StatusFetcher
	setCap     func(ctx context.Context, capGB float64) (ipc.Response, error)
	setRenewal func(ctx context.Context, day int) (ipc.Response, error)
	setISPUsed func(ctx context.Context, gb float64) (ipc.Response, error)
	setProfile     func(ctx context.Context, profile string) (ipc.Response, error)
	setToggle      func(ctx context.Context, cmd string, on bool) (ipc.Response, error)
	setApproveHost func(ctx context.Context, host string) (ipc.Response, error)
	httpSrv        *http.Server
	addr       string
}

func New(fetch StatusFetcher) (*Server, error) {
	if fetch == nil {
		return nil, fmt.Errorf("status fetcher must not be nil")
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return nil, fmt.Errorf("generate dashboard token: %w", err)
	}
	return &Server{
		token: hex.EncodeToString(raw[:]),
		fetch: fetch,
	}, nil
}

// SetCapSetter registers an optional callback handling custom quota cap updates.
func (s *Server) SetCapSetter(fn func(ctx context.Context, capGB float64) (ipc.Response, error)) {
	s.setCap = fn
}

// SetRenewalSetter registers an optional callback handling custom monthly renewal day updates.
func (s *Server) SetRenewalSetter(fn func(ctx context.Context, day int) (ipc.Response, error)) {
	s.setRenewal = fn
}

// SetISPUsedSetter registers an optional callback syncing household quota with an ISP app reading.
func (s *Server) SetISPUsedSetter(fn func(ctx context.Context, gb float64) (ipc.Response, error)) {
	s.setISPUsed = fn
}

// SetProfileSetter registers an optional callback switching quick-save profiles.
func (s *Server) SetProfileSetter(fn func(ctx context.Context, profile string) (ipc.Response, error)) {
	s.setProfile = fn
}

// SetToggleSetter registers an optional callback toggling boolean saver features.
func (s *Server) SetToggleSetter(fn func(ctx context.Context, cmd string, on bool) (ipc.Response, error)) {
	s.setToggle = fn
}

// SetApproveHostSetter registers an optional callback approving a learned video host.
func (s *Server) SetApproveHostSetter(fn func(ctx context.Context, host string) (ipc.Response, error)) {
	s.setApproveHost = fn
}

// Start binds an ephemeral loopback port and returns the authenticated launch URL.
func (s *Server) Start(ctx context.Context) (string, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", fmt.Errorf("listen dashboard: %w", err)
	}
	s.addr = ln.Addr().String()
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleIndex)
	mux.HandleFunc("/api/status", s.handleStatus)
	mux.HandleFunc("/api/cap", s.handleSetCap)
	mux.HandleFunc("/api/renewal", s.handleSetRenewal)
	mux.HandleFunc("/api/isp-used", s.handleSetISPUsed)
	mux.HandleFunc("/api/profile", s.handleSetProfile)
	mux.HandleFunc("/api/toggle", s.handleToggle)
	mux.HandleFunc("/api/approve-host", s.handleApproveHost)

	s.httpSrv = &http.Server{
		Handler:           s.guardHost(mux),
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
	}

	go func() {
		<-ctx.Done()
		shCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = s.httpSrv.Shutdown(shCtx)
	}()
	go func() {
		_ = s.httpSrv.Serve(ln)
	}()
	return fmt.Sprintf("http://%s/#t=%s", s.addr, s.token), nil
}

// URL returns the authenticated dashboard URL once Start has returned.
func (s *Server) URL() string {
	return fmt.Sprintf("http://%s/#t=%s", s.addr, s.token)
}

func (s *Server) guardHost(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != s.addr {
			http.Error(w, "forbidden host", http.StatusForbidden)
			return
		}
		if origin := r.Header.Get("Origin"); origin != "" && origin != "http://"+s.addr {
			http.Error(w, "forbidden origin", http.StatusForbidden)
			return
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) authorized(r *http.Request) bool {
	if q := r.URL.Query().Get("t"); q != "" && len(q) == len(s.token) {
		if subtle.ConstantTimeCompare([]byte(q), []byte(s.token)) == 1 {
			return true
		}
	}
	if h := r.Header.Get("X-FiberSaver-Token"); h != "" && len(h) == len(s.token) {
		if subtle.ConstantTimeCompare([]byte(h), []byte(s.token)) == 1 {
			return true
		}
	}
	// Never authenticate /api/* via cookies on 127.0.0.1: cookies are host-scoped,
	// not port-scoped, so another local port could steal a bearer token cookie.
	return false
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	// Clear any legacy host-scoped bearer cookie from older versions.
	if _, err := r.Cookie(tokenCookieName); err == nil {
		http.SetCookie(w, &http.Cookie{
			Name:     tokenCookieName,
			Value:    "",
			Path:     "/",
			MaxAge:   -1,
			HttpOnly: true,
			SameSite: http.SameSiteStrictMode,
		})
	}
	if q := r.URL.Query().Get("t"); q != "" {
		if !s.authorized(r) {
			http.Error(w, "unauthorized: open dashboard from the FiberSaver tray menu", http.StatusUnauthorized)
			return
		}
		http.Redirect(w, r, "/#t="+s.token, http.StatusSeeOther)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(uiHTML)
}

type apiPayload struct {
	ServiceOK    bool                  `json:"service_ok"`
	Error        string                `json:"error,omitempty"`
	Status       *ipc.StatusPayload    `json:"status,omitempty"`
	TopProcesses []ipc.TopProcessEntry `json:"top_processes,omitempty"`
	UpdatedUnix  int64                 `json:"updated_unix"`
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 1500*time.Millisecond)
	defer cancel()

	stResp, topResp, err := s.fetch(ctx)
	out := apiPayload{UpdatedUnix: time.Now().UTC().Unix()}
	if err != nil {
		out.Error = strings.TrimSpace(err.Error())
	} else if !stResp.OK {
		out.Error = stResp.Error
	} else {
		out.ServiceOK = true
		out.Status = stResp.Status
		if topResp.OK {
			out.TopProcesses = topResp.TopProcesses
		}
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(out)
}

func (s *Server) handleSetCap(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.setCap == nil {
		http.Error(w, "cap updates unavailable", http.StatusNotImplemented)
		return
	}
	var body struct {
		CapGB float64 `json:"cap_gb"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&body); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}
	if body.CapGB < 0.1 || body.CapGB > 100000 {
		http.Error(w, "cap_gb must be between 0.1 and 100000", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	resp, err := s.setCap(ctx, body.CapGB)
	s.writeJSONResp(w, resp, err)
}

func (s *Server) handleSetRenewal(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.setRenewal == nil {
		http.Error(w, "renewal day updates unavailable", http.StatusNotImplemented)
		return
	}
	var body struct {
		RenewalDay int `json:"renewal_day"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&body); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}
	if body.RenewalDay < 1 || body.RenewalDay > 31 {
		http.Error(w, "renewal_day must be an integer between 1 and 31", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	resp, err := s.setRenewal(ctx, body.RenewalDay)
	s.writeJSONResp(w, resp, err)
}

func (s *Server) handleSetISPUsed(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.setISPUsed == nil {
		http.Error(w, "isp sync unavailable", http.StatusNotImplemented)
		return
	}
	var body struct {
		ISPUsedGB float64 `json:"isp_used_gb"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&body); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}
	if body.ISPUsedGB < 0 || body.ISPUsedGB > 100000 {
		http.Error(w, "isp_used_gb must be between 0 and 100000", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	resp, err := s.setISPUsed(ctx, body.ISPUsedGB)
	s.writeJSONResp(w, resp, err)
}

func (s *Server) handleSetProfile(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.setProfile == nil {
		http.Error(w, "profile switching unavailable", http.StatusNotImplemented)
		return
	}
	var body struct {
		Profile string `json:"profile"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&body); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}
	switch body.Profile {
	case "max-saver", "we-home", "vodafone-hotspot", "study", "balanced":
	default:
		http.Error(w, "invalid profile", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	resp, err := s.setProfile(ctx, body.Profile)
	s.writeJSONResp(w, resp, err)
}

func (s *Server) handleToggle(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.setToggle == nil {
		http.Error(w, "toggles unavailable", http.StatusNotImplemented)
		return
	}
	var body struct {
		Cmd   string `json:"cmd"`
		Value bool   `json:"value"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&body); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}
	switch body.Cmd {
	case "set_auto_quality", "set_social_video", "set_study_mode", "pause_games", "set_lan_dns":
	default:
		http.Error(w, "invalid toggle command", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	resp, err := s.setToggle(ctx, body.Cmd, body.Value)
	s.writeJSONResp(w, resp, err)
}

func (s *Server) handleApproveHost(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.setApproveHost == nil {
		http.Error(w, "host approval unavailable", http.StatusNotImplemented)
		return
	}
	var body struct {
		Host string `json:"host"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&body); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}
	host := strings.TrimSpace(body.Host)
	if len(host) < 6 || len(host) > 253 {
		http.Error(w, "invalid host", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	resp, err := s.setApproveHost(ctx, host)
	s.writeJSONResp(w, resp, err)
}

func (s *Server) writeJSONResp(w http.ResponseWriter, resp ipc.Response, err error) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": err.Error()})
		return
	}
	if !resp.OK {
		w.WriteHeader(http.StatusBadRequest)
	}
	_ = json.NewEncoder(w).Encode(resp)
}
