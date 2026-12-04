//go:build linux || windows || darwin

package web_test

// E7 — RBAC AT THE HTTP BOUNDARY for the self-monitoring route.
//
// `/api/v1/system/status` was covered only at the SERVICE layer, where the caller
// constructs a Principal directly. That is not where an attacker sits: the real
// boundary is HTTP, where the role is resolved from an authenticated session. A route
// could be platform-admin-only in the service and still be reachable over HTTP if the
// handler forgot the check — this test closes that gap.
//
// It uses the same real session/TOTP request harness as the other admin endpoint
// tests, so the role comes from a genuine login, not a hand-built struct.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/cookiejar"
	"testing"
	"time"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/store"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/umcauth"
)

// loginAs creates an account with the given role, logs it in through a DEDICATED HTTP
// client (its own cookie jar), and returns that client plus a usable CSRF token.
//
// A separate client per identity is essential: `tw.client` is shared, so logging in as
// a second user would replace the first one's session and every subsequent assertion
// would silently test the wrong principal.
func loginAs(t *testing.T, tw *testWeb, username, role string, eventIDs []string) (*http.Client, string) {
	t.Helper()
	ctx := context.Background()
	now := time.Now()
	hash, err := umcauth.HashPassword(tw.password, umcauth.DefaultPasswordParams())
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	// The FIRST account must be bootstrapped; subsequent ones are created normally
	// (`BootstrapAuthUser` refuses a second call).
	var user store.AuthUser
	created, createErr := tw.store.CreateAuthUser(ctx, store.AuthUserInput{
		Username: username, PasswordHash: hash, Role: role, EventIDs: eventIDs, Now: now.Unix(),
	})
	if createErr != nil {
		if !errors.Is(createErr, store.ErrAuthAlreadyBootstrapped) {
			t.Fatalf("create %s: %v", username, createErr)
		}
		user, err = tw.store.BootstrapAuthUser(ctx, username, hash, now.Unix())
		if err != nil {
			t.Fatalf("bootstrap %s: %v", username, err)
		}
		if role != "platform_admin" || len(eventIDs) > 0 {
			if err := tw.store.SetAuthUserRoleAndScopes(ctx, user.UserID, role, eventIDs, now.Unix()); err != nil {
				t.Fatalf("set role for %s: %v", username, err)
			}
		}
	} else {
		user = created
	}
	totpSecret, err := umcauth.NewTOTPSecret()
	if err != nil {
		t.Fatalf("totp: %v", err)
	}
	sealed, err := umcauth.Seal(tw.master, []byte(totpSecret), []byte("umc-totp:"+user.UserID+":v1"))
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	if err := tw.store.SetAuthUserTOTP(ctx, user.UserID, sealed, 1, now.Unix()); err != nil {
		t.Fatalf("totp state: %v", err)
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("jar: %v", err)
	}
	// Reuse the test server's Transport (it trusts the harness TLS certificate); only
	// the cookie jar differs, which is what isolates the identities.
	client := &http.Client{Jar: jar, Transport: tw.client.Transport, Timeout: 30 * time.Second}
	pre := tw.startContextWith(t, client)
	status, raw := doRequest(t, tw, client, http.MethodPost, "/auth/login", pre,
		map[string]any{"username": username, "password": tw.password})
	if status != http.StatusOK {
		t.Fatalf("login %s status=%d body=%s", username, status, raw)
	}
	pending, _ := decodeMap(t, raw)["csrf_token"].(string)
	code, err := umcauth.TOTPCode(totpSecret, *tw.clock)
	if err != nil {
		t.Fatalf("code: %v", err)
	}
	status, raw = doRequest(t, tw, client, http.MethodPost, "/auth/totp", pending,
		map[string]any{"code": code})
	if status != http.StatusOK {
		t.Fatalf("TOTP %s status=%d body=%s", username, status, raw)
	}
	csrf, _ := decodeMap(t, raw)["csrf_token"].(string)
	if csrf == "" {
		t.Fatalf("no csrf token for %s", username)
	}
	return client, csrf
}

// TestSystemStatusHTTPIsPlatformAdminOnly proves the route is refused over HTTP for
// the two lower roles, and served for the platform admin.
func TestSystemStatusHTTPIsPlatformAdminOnly(t *testing.T) {
	tw := newTestWeb(t)
	ctx := context.Background()
	now := time.Now()
	eventA := "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
	if _, err := tw.store.CreateEvent(ctx, eventA, "sys-route", now.Unix()); err != nil {
		t.Fatalf("create event: %v", err)
	}

	// A platform admin must EXIST before any lower role is created: the store refuses
	// to remove the last enabled platform admin, so demoting the bootstrap account
	// would (correctly) fail. Create a permanent admin first.
	platformClient, platformCSRF := loginAs(t, tw, "sys-platform", "platform_admin", nil)

	// viewer: read-only in scope, must NOT reach a platform-admin route.
	viewerClient, viewerCSRF := loginAs(t, tw, "sys-viewer", "viewer", []string{eventA})
	status, raw := doRequest(t, tw, viewerClient, http.MethodGet, "/api/v1/system/status", viewerCSRF, nil)
	if status == http.StatusOK {
		t.Fatalf("a VIEWER read the platform system status over HTTP (body=%s)", raw)
	}
	if status != http.StatusForbidden && status != http.StatusNotFound {
		t.Fatalf("viewer status=%d, want 403 or 404 (no existence leak); body=%s", status, raw)
	}
	if len(raw) > 0 && containsAny(string(raw), "pool", "durability", "disk_pressure") {
		t.Fatalf("the refusal body leaked infrastructure fields: %s", raw)
	}

	// event_admin: privileged inside its events, still must NOT reach it.
	adminClient, adminCSRF := loginAs(t, tw, "sys-eventadmin", "event_admin", []string{eventA})
	status, raw = doRequest(t, tw, adminClient, http.MethodGet, "/api/v1/system/status", adminCSRF, nil)
	if status == http.StatusOK {
		t.Fatalf("an EVENT ADMIN read the platform system status over HTTP (body=%s)", raw)
	}
	// Same bar as the viewer: a specific refusal code, not merely "anything but 200"
	// (a 500 would mean the route crashed rather than being protected), and no
	// infrastructure fields in the refusal body.
	if status != http.StatusForbidden && status != http.StatusNotFound {
		t.Fatalf("event_admin status=%d, want 403 or 404 (no existence leak); body=%s", status, raw)
	}
	if containsAny(string(raw), "pool", "durability", "disk_pressure", "thresholds", "quarantine") {
		t.Fatalf("the event_admin refusal body leaked infrastructure fields: %s", raw)
	}

	// platform admin: allowed, and the payload carries the computed blocks.
	status, raw = doRequest(t, tw, platformClient, http.MethodGet, "/api/v1/system/status", platformCSRF, nil)
	if status != http.StatusOK {
		t.Fatalf("platform admin status=%d body=%s", status, raw)
	}
	// The API wraps payloads as {"v":1,"data":{...}}.
	envelope := decodeMap(t, raw)
	data, ok := envelope["data"].(map[string]any)
	if !ok {
		t.Fatalf("platform payload has no data envelope: %s", raw)
	}
	for _, field := range []string{"thresholds", "disk_pressure", "ingest_enabled", "quarantine", "retention", "alarms"} {
		if _, present := data[field]; !present {
			t.Fatalf("platform payload has no %q: %s", field, raw)
		}
	}
	// Disk pressure must be honest when no volume size is configured (this harness
	// sets none): "unknown" with no alarm, never a fabricated "normal".
	pressure, ok := data["disk_pressure"].(map[string]any)
	if !ok {
		t.Fatalf("disk_pressure is not an object: %s", raw)
	}
	if pressure["class"] != "unknown" {
		t.Fatalf("disk_pressure class = %v, want unknown when no volume is configured", pressure["class"])
	}
	// And it must still not leak credentials.
	lower := string(raw)
	for _, forbidden := range []string{"postgres://", "password", "PGPASSWORD"} {
		if containsAny(lower, forbidden) {
			t.Fatalf("system status leaked %q: %s", forbidden, raw)
		}
	}
}

func containsAny(haystack string, needles ...string) bool {
	for _, needle := range needles {
		if len(needle) > 0 && len(haystack) >= len(needle) {
			for i := 0; i+len(needle) <= len(haystack); i++ {
				if haystack[i:i+len(needle)] == needle {
					return true
				}
			}
		}
	}
	return false
}

// startContextWith fetches a pre-session CSRF token using a SPECIFIC client.
func (tw *testWeb) startContextWith(t *testing.T, client *http.Client) string {
	t.Helper()
	status, raw := doRequest(t, tw, client, http.MethodGet, "/auth/context", "", nil)
	if status != http.StatusOK {
		t.Fatalf("context status=%d body=%s", status, raw)
	}
	csrf, _ := decodeMap(t, raw)["csrf_token"].(string)
	if csrf == "" {
		t.Fatalf("context missing csrf: %s", raw)
	}
	return csrf
}

// doRequest issues one request through an explicit client (so the caller controls the
// cookie jar and therefore the identity).
func doRequest(t *testing.T, tw *testWeb, client *http.Client,
	method, path, csrf string, body any) (int, []byte) {
	t.Helper()
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, tw.server.URL+path, reader)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Cf-Access-Jwt-Assertion", tw.jwt)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if csrf != "" {
		req.Header.Set("X-CSRF-Token", csrf)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("do: %v", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	return resp.StatusCode, raw
}
