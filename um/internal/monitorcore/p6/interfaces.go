package p6

import (
	"context"
	"errors"
)

// The wiring ports. This package has no HTTP server, no database and no direct
// sbox-cm call: the privileged helper and the device registry arrive as
// interfaces so the same code can be tested and wired without either.

// RPC is the privileged helper seam. *e3broker.Broker already satisfies it,
// including the fresh-management pre-flight gate and the transport breaker:
//
//	func Dispatch(ctx context.Context, broker RPC, name, device string, actor map[string]string) (any, error)
//
// IMPORTANT ORDERING. The oracle refuses BEFORE any artifact or publication I/O
// unless the fresh management gate is satisfied, so the handler must call the
// broker's fresh pre-flight (broker.Status / an equivalent exported gate) first,
// then read the artifact/publication, then dispatch client.bundle. The RPC call
// itself is the one place the credential material is produced; nothing before it
// may fail after the private read has started without releasing the held file.
type RPC interface {
	P6Request(ctx context.Context, op string, payload map[string]any,
		actor map[string]string) (map[string]any, error)
}

// Registry is the read-only device registry seam. The authoritative registry
// lives behind the privileged helper; a wiring that needs the recipient
// identifier without a round trip uses BindingID, and any Registry must agree
// with it byte for byte or a prepared device will never match its publication.
type Registry interface {
	BindingID(name, device string) (string, error)
}

// HelperRefusal is a helper verdict with ok:false (or a malformed envelope). Its
// Code is the helper's closed code and must be mapped through the HTTP table,
// never guessed.
type HelperRefusal struct {
	Code string
}

func (e *HelperRefusal) Error() string { return "p6: helper refused " + e.Code }

// IsHelperRefusal reports whether err is a helper refusal with the given code.
func IsHelperRefusal(err error, code string) bool {
	var refusal *HelperRefusal
	if !errors.As(err, &refusal) {
		return false
	}
	return refusal.Code == code
}

// ClientBundlePayload builds the closed client.bundle request body:
// exactly {"name","device"} for two canonical names.
func ClientBundlePayload(name, device string) (map[string]any, error) {
	if !validClientName(name) || !validClientName(device) {
		return nil, newError(CodeSchema)
	}
	return map[string]any{"name": name, "device": device}, nil
}

// ClientBundleParts dispatches the one sensitive client.bundle export and
// returns the decoded parts document. A helper refusal is returned as
// *HelperRefusal; a transport failure is returned unchanged. The caller owns the
// fresh-management gate, the concurrency slot and the response deadline.
func ClientBundleParts(ctx context.Context, rpc RPC, name, device string,
	actor map[string]string) (any, error) {

	if rpc == nil {
		return nil, newError(CodeUnavailable)
	}
	payload, err := ClientBundlePayload(name, device)
	if err != nil {
		return nil, err
	}
	verdict, err := rpc.P6Request(ctx, "client.bundle", payload, actor)
	if err != nil {
		return nil, err
	}
	if verdict == nil {
		return nil, &HelperRefusal{Code: string(CodeUnavailable)}
	}
	if okValue, ok := verdict["ok"].(bool); !ok || !okValue {
		return nil, &HelperRefusal{Code: helperRefusalCode(verdict)}
	}
	// A missing data member is not a transport failure: the caller's validation
	// refuses it (the oracle's assemble/parts checks did exactly that).
	return verdict["data"], nil
}

func helperRefusalCode(verdict map[string]any) string {
	errorBody, ok := verdict["error"].(map[string]any)
	if !ok {
		return string(CodeUnavailable)
	}
	code, ok := errorBody["code"].(string)
	if !ok || code == "" {
		return string(CodeUnavailable)
	}
	return code
}
