package monitorservice

// The server-sent-events stream.
//
// This is the dashboard's live view, and its contract is the oracle's rather than a
// modern one: the initial body is exactly `retry: 3000\n\n`, each publication is one
// `event: snapshot` frame, and the connection is not reused. The browser's EventSource
// reconnects on its own, so the server never needs a "you are logged out" event: the
// reconnect hits the session gate and answers 401, which is what puts the page back on
// the login view.
//
// The session is revalidated BEFORE EVERY FRAME. That is what makes logout, an idle
// timeout and a password change (which revokes every session) stop an already-open
// stream within one publish tick instead of at the next reconnect.

import (
	"fmt"
	"net/http"
	"strconv"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/monitorauth"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/monitorweb"
)

func streamSnapshot(writer http.ResponseWriter, request *http.Request,
	components *Components, auth *monitorauth.Store, session *monitorweb.Session) {

	if components == nil || components.Broker == nil {
		writeStreamRefusal(writer)
		return
	}
	version, _ := components.Broker.SnapshotJSON()

	for _, pair := range monitorweb.SecurityHeaders {
		writer.Header().Set(pair[0], pair[1])
	}
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Content-Type", "text/event-stream")
	writer.Header().Set("Connection", "close")
	writer.WriteHeader(200)

	flusher, ok := writer.(http.Flusher)
	if !ok {
		// A ResponseWriter that cannot flush is not a stream: answering with the
		// retry line and closing would look like a subscription that never fires.
		return
	}
	if _, err := fmt.Fprint(writer, "retry: 3000\n\n"); err != nil {
		return
	}
	flusher.Flush()

	frames := components.Broker.Subscribe()
	for {
		select {
		case <-request.Context().Done():
			return
		case publication, open := <-frames:
			if !open {
				return
			}
			if publication.Version <= version {
				// Subscribe hands the CURRENT publication to a new subscriber so
				// nobody waits a tick for the first frame. This route has already
				// sent nothing but the retry line, and the oracle starts from the
				// NEXT publication, so the current one is skipped here rather than
				// duplicated on the wire.
				continue
			}
			if auth != nil && session != nil {
				if auth.Sessions.Resolve(session.Token) == nil {
					return
				}
			}
			if _, err := fmt.Fprintf(writer,
				"event: snapshot\ndata: %s\n\n", publication.JSON); err != nil {
				return
			}
			flusher.Flush()
			version = publication.Version
		}
	}
}

// writeStreamRefusal is the non-stream answer for a monitor with no broker.
func writeStreamRefusal(writer http.ResponseWriter) {
	for _, pair := range monitorweb.SecurityHeaders {
		writer.Header().Set(pair[0], pair[1])
	}
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Content-Type", "application/json")
	body := []byte(`{"error":"not available"}`)
	writer.Header().Set("Content-Length", strconv.Itoa(len(body)))
	writer.WriteHeader(503)
	_, _ = writer.Write(body)
}
