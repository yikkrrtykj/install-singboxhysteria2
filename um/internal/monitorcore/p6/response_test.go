package p6

import (
	"context"
	"errors"
	"testing"
)

func headerValue(headers []Header, name string) string {
	for _, header := range headers {
		if header.Name == name {
			return header.Value
		}
	}
	return ""
}

func TestClientBundleDownloadHeaders(t *testing.T) {
	download, err := ClientBundleDownload("event-pc", "laptop-01", 1234)
	if err != nil {
		t.Fatalf("ClientBundleDownload: %v", err)
	}
	if download.Filename != "event-pc-laptop-01-client-bundle.zip" {
		t.Fatalf("filename = %q", download.Filename)
	}
	headers := download.Headers()
	checks := map[string]string{
		"Content-Type":        "application/zip",
		"Content-Length":      "1234",
		"Cache-Control":       "no-store, no-cache, must-revalidate",
		"Pragma":              "no-cache",
		"Expires":             "0",
		"Content-Disposition": `attachment; filename="event-pc-laptop-01-client-bundle.zip"`,
	}
	for name, want := range checks {
		if got := headerValue(headers, name); got != want {
			t.Fatalf("%s = %q, want %q", name, got, want)
		}
	}
	if headerValue(headers, DistributionScopeHeader) != "" {
		t.Fatal("client bundle grew a distribution-scope header")
	}
}

func TestQualityDownloadHeaders(t *testing.T) {
	download, err := QualityDownload("event-pc", "laptop-01", 10)
	if err != nil {
		t.Fatalf("QualityDownload: %v", err)
	}
	if download.Filename != "event-pc-laptop-01-quality.zip" {
		t.Fatalf("filename = %q", download.Filename)
	}
	if got := headerValue(download.Headers(), "Content-Disposition"); got != `attachment; filename="event-pc-laptop-01-quality.zip"` {
		t.Fatalf("Content-Disposition = %q", got)
	}
}

func TestWindowsDownloadHeaders(t *testing.T) {
	software, err := WindowsSoftwareDownload("lab", 99)
	if err != nil {
		t.Fatalf("WindowsSoftwareDownload: %v", err)
	}
	if software.Filename != "p6-windows-lab.zip" {
		t.Fatalf("software filename = %q", software.Filename)
	}
	if got := headerValue(software.Headers(), DistributionScopeHeader); got != "lab" {
		t.Fatalf("scope header = %q", got)
	}
	combined, err := WindowsClientDownload("event-pc", "laptop-01", 100, "production")
	if err != nil {
		t.Fatalf("WindowsClientDownload: %v", err)
	}
	if combined.Filename != "event-pc-laptop-01-windows-client.zip" {
		t.Fatalf("combined filename = %q", combined.Filename)
	}
	headers := combined.Headers()
	if got := headerValue(headers, DistributionScopeHeader); got != "production" {
		t.Fatalf("scope header = %q", got)
	}
	if got := headerValue(headers, "Content-Length"); got != "100" {
		t.Fatalf("Content-Length = %q", got)
	}

	for name, run := range map[string]func() error{
		"bad client name": func() error {
			_, err := ClientBundleDownload("../bad", "laptop-01", 1)
			return err
		},
		"bad scope": func() error {
			_, err := WindowsSoftwareDownload("staging", 1)
			return err
		},
		"negative length": func() error {
			_, err := QualityDownload("event-pc", "laptop-01", -1)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			if err := run(); err == nil {
				t.Fatal("invalid download descriptor accepted")
			}
		})
	}
}

func TestHTTPStatusTable(t *testing.T) {
	checks := map[Code]int{
		CodeArtifact:           503,
		CodeBundle:             502,
		CodeWindowsUnavailable: 503,
		CodeQualityUnavailable: 503,
		CodeSchema:             400,
		CodeUnavailable:        503,
	}
	for code, want := range checks {
		got, ok := HTTPStatus(code)
		if !ok || got != want {
			t.Fatalf("HTTPStatus(%s) = %d,%v want %d", code, got, ok, want)
		}
	}
	if _, ok := HTTPStatus("E_NOT_A_REAL_CODE"); ok {
		t.Fatal("unknown code mapped")
	}
}

func TestErrorCodesRenderBare(t *testing.T) {
	for _, code := range []Code{CodeArtifact, CodeBundle, CodeWindowsUnavailable, CodeQualityUnavailable} {
		err := newError(code)
		if err.Error() != string(code) {
			t.Fatalf("error text = %q, want %q", err.Error(), code)
		}
		if !Is(err, code) {
			t.Fatalf("Is(%s) false", code)
		}
	}
	if Is(errors.New("other"), CodeBundle) {
		t.Fatal("unrelated error matched")
	}
}

// -- RPC wiring ----------------------------------------------------------------------

type fakeRPC struct {
	verdict map[string]any
	err     error
	op      string
	payload map[string]any
}

func (f *fakeRPC) P6Request(_ context.Context, op string, payload map[string]any,
	_ map[string]string) (map[string]any, error) {

	f.op = op
	f.payload = payload
	return f.verdict, f.err
}

func TestClientBundlePayloadIsClosed(t *testing.T) {
	payload, err := ClientBundlePayload("event-pc", "laptop-01")
	if err != nil {
		t.Fatalf("ClientBundlePayload: %v", err)
	}
	if len(payload) != 2 || payload["name"] != "event-pc" || payload["device"] != "laptop-01" {
		t.Fatalf("payload = %v", payload)
	}
	if _, err := ClientBundlePayload("../bad", "laptop-01"); !Is(err, CodeSchema) {
		t.Fatalf("invalid payload name accepted: %v", err)
	}
}

func TestClientBundlePartsDispatchesAndRefuses(t *testing.T) {
	parts := map[string]any{"format": PartsFormat}
	rpc := &fakeRPC{verdict: map[string]any{"ok": true, "data": parts}}
	got, err := ClientBundleParts(context.Background(), rpc, "event-pc", "laptop-01", map[string]string{"session_fp": "x"})
	if err != nil {
		t.Fatalf("ClientBundleParts: %v", err)
	}
	if rpc.op != "client.bundle" {
		t.Fatalf("dispatched op %q", rpc.op)
	}
	if got == nil {
		t.Fatal("parts not returned")
	}

	refused := &fakeRPC{verdict: map[string]any{"ok": false,
		"error": map[string]any{"code": "E_P6_REVOKED"}}}
	if _, err := ClientBundleParts(context.Background(), refused, "event-pc", "laptop-01", nil); !IsHelperRefusal(err, "E_P6_REVOKED") {
		t.Fatalf("helper refusal not surfaced: %v", err)
	}
	malformed := &fakeRPC{verdict: map[string]any{"ok": false}}
	if _, err := ClientBundleParts(context.Background(), malformed, "event-pc", "laptop-01", nil); !IsHelperRefusal(err, "E_P6_UNAVAILABLE") {
		t.Fatalf("malformed verdict not mapped: %v", err)
	}
	transport := &fakeRPC{err: errors.New("transport")}
	if _, err := ClientBundleParts(context.Background(), transport, "event-pc", "laptop-01", nil); err == nil {
		t.Fatal("transport failure swallowed")
	}
	if _, err := ClientBundleParts(context.Background(), nil, "event-pc", "laptop-01", nil); !Is(err, CodeUnavailable) {
		t.Fatalf("nil rpc accepted: %v", err)
	}
}
