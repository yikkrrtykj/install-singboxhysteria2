package monitorservice

// The authentication and access-administration handlers.
//
// Each handler answers the oracle's exact status and body, because these are the
// responses the existing dashboard's scripting branches on: `status`, `error`,
// `retry_after`, `idle_remaining_seconds` and `expires_in` are read by name, and a
// renamed field is a broken page rather than a cosmetic difference.
//
// Two rules hold everywhere in this file:
//
//   - the password, the recovery key and the session token are never echoed, never
//     logged and never placed in an error body;
//   - every refusal happens BEFORE the expensive work. The CSRF gate runs in the
//     pipeline, and the rate limiter is checked before any scrypt verification, so a
//     cross-site request or a locked-out caller cannot spend this process's CPU.

import (
	"encoding/json"
	"net/netip"
	"strconv"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/monitorauth"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/monitorweb"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/pyval"
)

// authSurface holds what the auth family needs. It is a struct rather than a set of
// free functions because the recovery path is registered with the pipeline directly
// and needs the same dependencies.
type authSurface struct {
	store    *monitorauth.Store
	policy   *AccessPolicy
	recovery *RecoveryState
}

// mount registers every auth operation by its dispatcher key.
func (a *authSurface) mount(handlers map[string]monitorweb.Handler) {
	register := func(operation string, handler func(*monitorweb.Inbound) monitorweb.Response) {
		handlers[monitorweb.HandlerKey(monitorweb.Gated{
			Family: monitorweb.FamilyAuth, Operation: operation})] =
			func(inbound *monitorweb.Inbound, _ monitorweb.Gated) monitorweb.Response {
				return handler(inbound)
			}
	}
	register("login", a.login)
	register("logout", a.logout)
	register("password", a.password)
	register("whitelist.add", a.whitelistAdd)
	register("whitelist.remove", a.whitelistRemove)
	register("recovery.rotate", a.recoveryRotate)
	register("session.activity", a.sessionActivity)
	register("step-up", a.stepUp)
}

// login is POST /api/v1/login {password}.
func (a *authSurface) login(inbound *monitorweb.Inbound) monitorweb.Response {
	if a.store == nil || !a.store.PasswordConfigured() {
		return refusal(503, "authentication not configured")
	}
	password, ok := stringField(inbound.Body, "password")
	if !ok {
		return refusal(400, "password required")
	}
	if allowed, retry := a.store.Limiter.Check(inbound.Remote); !allowed {
		return rateLimited("too many failed attempts; try again later", retry)
	}
	token, err := a.store.Login(password)
	if err != nil {
		a.store.Limiter.RecordFailure(inbound.Remote)
		return refusal(401, "invalid password")
	}
	a.store.Limiter.RecordSuccess(inbound.Remote)
	return monitorweb.Response{
		Status:  200,
		Payload: map[string]string{"status": "ok"},
		Headers: [][2]string{{"Set-Cookie", monitorweb.SessionCookie(token,
			int(a.store.Sessions.TTL().Seconds()), inbound.Secure)}},
	}
}

// logout is POST /api/v1/logout. Dropping the session also drops its step-up.
func (a *authSurface) logout(inbound *monitorweb.Inbound) monitorweb.Response {
	if a.store != nil && inbound.Session != nil {
		a.store.Sessions.Drop(inbound.Session.Token)
	}
	return monitorweb.Response{
		Status:  200,
		Payload: map[string]string{"status": "ok"},
		Headers: [][2]string{{"Set-Cookie",
			monitorweb.SessionCookie("", 0, inbound.Secure)}},
	}
}

// sessionActivity is POST /api/v1/session/activity with an EMPTY object body.
//
// The body check is the oracle's and it is not ceremony: this endpoint renews the
// inactivity deadline, so it must be impossible to smuggle a mutation through it.
func (a *authSurface) sessionActivity(inbound *monitorweb.Inbound) monitorweb.Response {
	body, ok := decodeObject(inbound.Body)
	if !ok || len(body) != 0 {
		return refusal(400, "invalid activity body")
	}
	remaining, live := a.store.Sessions.Activity(inbound.Session.Token)
	if !live {
		return refusal(401, "login required")
	}
	return monitorweb.Response{Status: 200, Payload: map[string]any{
		"status":                 "ok",
		"idle_remaining_seconds": pyFloat(remaining.Seconds()),
	}}
}

// stepUp opens the legacy 300-second window. The password is verified with the SAME
// store and the SAME lockout budget as login.
func (a *authSurface) stepUp(inbound *monitorweb.Inbound) monitorweb.Response {
	if a.store == nil {
		return refusal(401, "login required")
	}
	password, ok := stringField(inbound.Body, "password")
	if !ok {
		return refusal(400, "password required")
	}
	if allowed, retry := a.store.Limiter.Check(inbound.Remote); !allowed {
		return rateLimited("rate_limited", retry)
	}
	if !a.store.VerifyPassword(password) {
		a.store.Limiter.RecordFailure(inbound.Remote)
		return refusal(401, "invalid_credentials")
	}
	a.store.Limiter.RecordSuccess(inbound.Remote)
	ttl := a.store.Sessions.StepUpTTL()
	if _, granted := a.store.Sessions.GrantStepUp(inbound.Session.Token, ttl); !granted {
		// The session vanished between the gate and the grant. Never claim a window.
		return refusal(401, "login required")
	}
	return monitorweb.Response{Status: 200, Payload: map[string]any{
		"status":     "ok",
		"expires_in": pyFloat(ttl.Seconds()),
	}}
}

// password is POST /api/v1/password {current_password, new_password}.
func (a *authSurface) password(inbound *monitorweb.Inbound) monitorweb.Response {
	body, ok := decodeObject(inbound.Body)
	if !ok {
		return refusal(400, "invalid request body")
	}
	current, currentOK := body["current_password"].(string)
	replacement, newOK := body["new_password"].(string)
	if !currentOK || !newOK {
		return refusal(400, "current_password and new_password required")
	}
	if a.store == nil {
		return refusal(503, "authentication not configured")
	}
	if allowed, _ := a.store.Limiter.Check(inbound.Remote); !allowed {
		return refusal(429, "try again later")
	}
	if !a.store.VerifyPassword(current) {
		a.store.Limiter.RecordFailure(inbound.Remote)
		return refusal(403, "current password is wrong")
	}
	a.store.Limiter.RecordSuccess(inbound.Remote)
	// SetPassword writes BEFORE publishing the new hash and drops every session,
	// which is why the response is a plain success the page must follow with a
	// fresh login.
	if err := a.store.SetPassword(replacement); err != nil {
		return refusal(400, err.Error())
	}
	return monitorweb.Response{Status: 200,
		Payload: map[string]string{"status": "ok"}}
}

// whitelistAdd is POST /api/v1/whitelist {entry}.
func (a *authSurface) whitelistAdd(inbound *monitorweb.Inbound) monitorweb.Response {
	entry, ok := stringField(inbound.Body, "entry")
	if !ok {
		return refusal(400, "entry required")
	}
	if a.policy == nil {
		return refusal(503, "not available")
	}
	canonical, err := ParseEntry(entry)
	if err != nil {
		return refusal(400, "invalid IP or CIDR entry")
	}
	if _, err := a.policy.Add(canonical); err != nil {
		return refusal(500, "internal error")
	}
	return monitorweb.Response{Status: 200, Payload: map[string]any{
		"status":    "ok",
		"entry":     canonical,
		"whitelist": a.policy.Entries(),
	}}
}

// whitelistRemove is POST /api/v1/whitelist/remove {entry, confirm?}.
//
// Removing the network the caller is ON would lock the browser out, so it requires an
// explicit confirmation. That is a safety interlock, not an authorization step: the
// session, CSRF and the caller's address are already established.
func (a *authSurface) whitelistRemove(inbound *monitorweb.Inbound) monitorweb.Response {
	body, ok := decodeObject(inbound.Body)
	if !ok {
		return refusal(400, "entry required")
	}
	entry, ok := body["entry"].(string)
	if !ok {
		return refusal(400, "entry required")
	}
	if a.policy == nil {
		return refusal(503, "not available")
	}
	canonical, err := ParseEntry(entry)
	if err != nil {
		return refusal(400, "invalid IP or CIDR entry")
	}
	if a.policy.Covers(canonical, inbound.Remote) && body["confirm"] != true {
		return refusal(409, "confirm required: removing your current IP will lock "+
			"this browser out; the recovery key will be required")
	}
	removed, err := a.policy.Remove(canonical)
	if err != nil {
		return refusal(500, "internal error")
	}
	if !removed {
		return refusal(404, "entry not found")
	}
	return monitorweb.Response{Status: 200, Payload: map[string]any{
		"status":    "ok",
		"whitelist": a.policy.Entries(),
	}}
}

// recoveryRotate is POST /api/v1/recovery/rotate {current_password}.
func (a *authSurface) recoveryRotate(inbound *monitorweb.Inbound) monitorweb.Response {
	body, ok := decodeObject(inbound.Body)
	if !ok {
		return refusal(400, "current_password required")
	}
	current, ok := body["current_password"].(string)
	if !ok {
		return refusal(400, "current_password required")
	}
	if a.store == nil {
		return refusal(401, "login required")
	}
	if allowed, _ := a.store.Limiter.Check(inbound.Remote); !allowed {
		return refusal(429, "try again later")
	}
	if !a.store.VerifyPassword(current) {
		a.store.Limiter.RecordFailure(inbound.Remote)
		return refusal(403, "current password is wrong")
	}
	a.store.Limiter.RecordSuccess(inbound.Remote)
	key, err := monitorauth.GenerateRecoveryKey()
	if err != nil {
		return refusal(500, "internal error")
	}
	if err := a.store.SetRecoveryKey(key); err != nil {
		return refusal(500, "internal error")
	}
	// Shown exactly once, in this response. Only the hash is stored.
	return monitorweb.Response{Status: 200, Payload: map[string]any{
		"status":       "ok",
		"recovery_key": key,
	}}
}

// recoveryResponse is POST /api/v1/recovery {key} -- the whitelist exemption.
//
// It can do exactly one thing: add the REAL socket peer address. It cannot create a
// session, view the whitelist, add an arbitrary target, change the password or touch
// any proxy configuration. The target is never a caller-supplied value.
func (a *authSurface) recoveryResponse(inbound *monitorweb.Inbound) monitorweb.Response {
	if a.store == nil || !a.store.RecoveryConfigured() {
		// Uniform generic refusal: never reveal whether recovery is configured.
		return refusal(403, "invalid recovery key")
	}
	key, ok := stringField(inbound.Body, "key")
	if !ok || key == "" {
		return refusal(400, "recovery key required")
	}
	if a.recovery == nil {
		return refusal(503, "not available")
	}
	if allowed, retry := a.recovery.Limiter.Check(inbound.Remote); !allowed {
		return rateLimited("too many failed recovery attempts; try again later", retry)
	}
	acquired, retry := a.recovery.Guard.TryAcquire()
	if !acquired {
		return rateLimited("recovery verification is busy; try again later", retry)
	}
	defer a.recovery.Guard.Release()
	if !a.store.VerifyRecoveryKey(key) {
		a.recovery.Limiter.RecordFailure(inbound.Remote)
		return refusal(403, "invalid recovery key")
	}
	a.recovery.Limiter.RecordSuccess(inbound.Remote)
	entry, ok := hostEntryForIP(inbound.Remote)
	if !ok {
		return refusal(400, "invalid source address")
	}
	if a.policy == nil {
		return refusal(503, "not available")
	}
	stored, err := a.policy.Add(entry)
	if err != nil {
		return refusal(500, "internal error")
	}
	return monitorweb.Response{Status: 200, Payload: map[string]any{
		"status":  "ok",
		"ip":      inbound.Remote,
		"entry":   stored,
		"message": "IP added. Please login normally.",
	}}
}

// -- helpers -----------------------------------------------------------------------

// pyFloat renders a JSON number exactly as Python's json encoder renders a float.
//
// It matters for the two fields that carry a duration: Python writes 300.0 where Go's
// encoder would write 300, and a byte-level comparison of the two surfaces must not
// depend on which language produced the body.
type pyFloat float64

func (f pyFloat) MarshalJSON() ([]byte, error) {
	rendered, err := pyval.FloatRepr(float64(f))
	if err != nil {
		return nil, err
	}
	return []byte(rendered), nil
}

// refusal is a closed JSON error body.
func refusal(status int, message string) monitorweb.Response {
	return monitorweb.Response{Status: status,
		Payload: map[string]string{"error": message}}
}

// rateLimited is the 429 with the Retry-After header the UI reads.
func rateLimited(message string, retry int) monitorweb.Response {
	return monitorweb.Response{
		Status: 429,
		Payload: map[string]any{
			"error":       message,
			"retry_after": retry,
		},
		Headers: [][2]string{{"Retry-After", strconv.Itoa(retry)}},
	}
}

// decodeObject parses a JSON OBJECT body. Anything else -- empty, malformed, an array,
// null, a string -- is ok=false, which is the oracle's `_json_body()` contract.
func decodeObject(body []byte) (map[string]any, bool) {
	if len(body) == 0 {
		return nil, false
	}
	var value any
	if err := json.Unmarshal(body, &value); err != nil {
		return nil, false
	}
	object, ok := value.(map[string]any)
	return object, ok
}

// stringField reads one string field from a JSON object body.
func stringField(body []byte, name string) (string, bool) {
	object, ok := decodeObject(body)
	if !ok {
		return "", false
	}
	value, ok := object[name].(string)
	return value, ok
}

// hostEntryForIP renders the /32 or /128 host entry for a peer address.
func hostEntryForIP(address string) (string, bool) {
	parsed, err := netip.ParseAddr(address)
	if err != nil {
		return "", false
	}
	parsed = parsed.Unmap()
	return netip.PrefixFrom(parsed, parsed.BitLen()).Masked().String(), true
}
