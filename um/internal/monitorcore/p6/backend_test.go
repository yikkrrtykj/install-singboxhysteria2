package p6

import "testing"

// TestDefaultBackendRefusesWithoutPosixAuthority pins the fail-closed platform
// rule: when the running platform cannot prove POSIX ownership/mode/link rules,
// every reader refuses with its own closed code instead of trusting the OS. On
// Linux this test skips because the real backend CAN prove them.
func TestDefaultBackendRefusesWithoutPosixAuthority(t *testing.T) {
	if newRealFS().Posix() {
		t.Skip("this platform enforces POSIX authority")
	}
	if _, _, err := ReadArtifact("/artifact"); !Is(err, CodeArtifact) {
		t.Fatalf("artifact reader did not refuse closed: %v", err)
	}
	if _, err := OpenRelease(nil, "/distribution"); !Is(err, CodeWindowsUnavailable) {
		t.Fatalf("distribution reader did not refuse closed: %v", err)
	}
	if _, err := OpenRecipient("event-pc", "laptop-01", "/quality"); !Is(err, CodeQualityUnavailable) {
		t.Fatalf("quality reader did not refuse closed: %v", err)
	}
}
