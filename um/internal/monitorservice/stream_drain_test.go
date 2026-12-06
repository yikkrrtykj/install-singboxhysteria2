package monitorservice

// Regression: http.Server.Shutdown must be able to FINISH while a dashboard SSE
// stream is open.
//
// Go's Shutdown waits for active handlers and does not cancel their request
// contexts; the stream handler only exits on client disconnect or a broker
// subscription close, and the broker was originally stopped only after Shutdown
// returned. An open dashboard tab therefore held the drain for the full budget,
// and the process exited 0 for a teardown it had not completed.

import (
	"bufio"
	"context"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestOpenStreamDoesNotBlockShutdown(t *testing.T) {
	f := newSurfaceFixture(t)
	surface := BuildSurface(f.components, f.options)

	server := &http.Server{Handler: surface}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	served := make(chan error, 1)
	go func() { served <- server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })
	base := "http://" + listener.Addr().String()

	client := &http.Client{Timeout: 10 * time.Second}
	request, _ := http.NewRequest("GET", base+"/api/v1/stream", nil)
	request.Header.Set("Accept", "text/event-stream")
	request.Header.Set("Cookie", "monitor_session="+f.token)
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		t.Fatalf("stream status = %d", response.StatusCode)
	}
	// Reading the preamble proves the stream handler is actively serving THIS
	// connection, so the drain below is not a race against request setup.
	reader := bufio.NewReader(response.Body)
	preamble, err := reader.ReadString('\n')
	if err != nil {
		t.Fatalf("stream preamble: %v", err)
	}
	if !strings.Contains(preamble, "retry:") {
		t.Fatalf("stream preamble = %q", preamble)
	}

	// This is the production wiring the entry point applies when it builds the
	// http.Server.
	RegisterStreamDrain(server, f.components)

	drained := make(chan error, 1)
	started := time.Now()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		drained <- server.Shutdown(ctx)
	}()
	select {
	case err := <-drained:
		if err != nil {
			t.Fatalf("Shutdown with an open stream returned %v after %s; the "+
				"broker drain hook did not unblock the stream",
				err, time.Since(started))
		}
		if elapsed := time.Since(started); elapsed > 2*time.Second {
			t.Fatalf("Shutdown took %s", elapsed)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Shutdown never returned; an open stream blocked the drain")
	}
	select {
	case <-served:
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not return after Shutdown")
	}
}
