package web

// UM-D monitoring read API. Every route is GET-only on the authenticated Web
// plane (Cloudflare Access JWT + active UM-C session), resolves the caller's
// role/event scope on the server, and delegates to internal/monitoring for
// bounded aggregation. The browser can never widen scope through query
// parameters: unknown/duplicate parameters are rejected, SQL scope comes only
// from the authenticated principal, and the id/range/limit validation mirrors
// the frozen B4 conventions.

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitoring"
)

// monitoringPathPrefix is the route group served by this file.
const monitoringPathPrefix = "monitoring"

func (h *Handler) routeMonitoring(w http.ResponseWriter, r *http.Request, parts []string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		h.writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return
	}
	if len(parts) == 0 {
		h.writeError(w, http.StatusNotFound, "endpoint_not_found", "unknown endpoint")
		return
	}
	id, ok := h.requireActive(w, r)
	if !ok {
		return
	}
	switch parts[0] {
	case "overview":
		if len(parts) != 1 {
			h.writeError(w, http.StatusNotFound, "endpoint_not_found", "unknown endpoint")
			return
		}
		h.monitoringOverview(w, r, id)
	case "nodes":
		h.monitoringNodes(w, r, id, parts[1:])
	case "windows":
		if len(parts) != 1 {
			h.writeError(w, http.StatusNotFound, "endpoint_not_found", "unknown endpoint")
			return
		}
		h.monitoringWindows(w, r, id)
	case "topology":
		if len(parts) != 1 {
			h.writeError(w, http.StatusNotFound, "endpoint_not_found", "unknown endpoint")
			return
		}
		h.monitoringTopology(w, r, id)
	case "timeline":
		if len(parts) != 1 {
			h.writeError(w, http.StatusNotFound, "endpoint_not_found", "unknown endpoint")
			return
		}
		h.monitoringTimeline(w, r, id)
	default:
		h.writeError(w, http.StatusNotFound, "endpoint_not_found", "unknown endpoint")
	}
}

// monitoringQueryParams validates the exact parameter allow-list for one route.
// Unknown or repeated parameters are a 400, never ignored.
func (h *Handler) monitoringQueryParams(w http.ResponseWriter, r *http.Request, allowed ...string) (map[string]string, bool) {
	permitted := make(map[string]bool, len(allowed))
	for _, key := range allowed {
		permitted[key] = true
	}
	values := r.URL.Query()
	out := make(map[string]string, len(values))
	for key, entries := range values {
		if !permitted[key] || len(entries) != 1 {
			h.writeError(w, http.StatusBadRequest, "invalid_request", "invalid monitoring query parameter")
			return nil, false
		}
		out[key] = entries[0]
	}
	return out, true
}

func (h *Handler) monitoringEventID(w http.ResponseWriter, params map[string]string) (string, bool) {
	eventID := strings.TrimSpace(params["event_id"])
	if eventID == "" {
		h.writeError(w, http.StatusBadRequest, "invalid_request", "event_id is required")
		return "", false
	}
	return eventID, true
}

func parseMonitoringInt(raw string, min, max int64) (int64, bool) {
	if strings.TrimSpace(raw) == "" {
		return 0, true
	}
	value, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || value < min || value > max {
		return 0, false
	}
	return value, true
}

func (h *Handler) monitoringWindow(w http.ResponseWriter, params map[string]string) (int64, int64, bool) {
	from, ok := parseMonitoringInt(params["from"], 0, 1000000000000)
	if !ok {
		h.writeError(w, http.StatusBadRequest, "invalid_request", "invalid from timestamp")
		return 0, 0, false
	}
	to, ok := parseMonitoringInt(params["to"], 0, 1000000000000)
	if !ok {
		h.writeError(w, http.StatusBadRequest, "invalid_request", "invalid to timestamp")
		return 0, 0, false
	}
	return from, to, true
}

func (h *Handler) monitoringLimitOffset(w http.ResponseWriter, params map[string]string, defaultLimit int, maxLimit int) (int, int, bool) {
	limit := defaultLimit
	if raw, present := params["limit"]; present {
		value, err := strconv.Atoi(raw)
		if err != nil || value < 1 || value > maxLimit {
			h.writeError(w, http.StatusBadRequest, "invalid_request", "invalid limit")
			return 0, 0, false
		}
		limit = value
	}
	offset := 0
	if raw, present := params["offset"]; present {
		value, err := strconv.Atoi(raw)
		if err != nil || value < 0 || value > 100000 {
			h.writeError(w, http.StatusBadRequest, "invalid_request", "invalid offset")
			return 0, 0, false
		}
		offset = value
	}
	return limit, offset, true
}

// writeMonitoringError maps the monitoring sentinel errors onto the frozen
// closed error vocabulary. It never echoes an event/node id or storage detail.
func (h *Handler) writeMonitoringError(w http.ResponseWriter, r *http.Request, id *identity, err error) {
	switch {
	case errors.Is(err, monitoring.ErrEventForbidden):
		h.auditIdentity(r, id, "umd_monitoring_denied", monitoringPathPrefix, "denied")
		h.writeError(w, http.StatusForbidden, "forbidden", "event scope does not permit this monitoring read")
	case errors.Is(err, monitoring.ErrEventUnknown):
		h.writeError(w, http.StatusNotFound, "not_found", "event not found")
	case errors.Is(err, monitoring.ErrNodeUnknown):
		h.writeError(w, http.StatusNotFound, "not_found", "node not found")
	case errors.Is(err, monitoring.ErrInvalidArgument):
		h.writeError(w, http.StatusBadRequest, "invalid_request", "invalid monitoring query")
	default:
		h.writeError(w, http.StatusServiceUnavailable, "monitoring_unavailable", "monitoring data unavailable; retry")
	}
}

func (h *Handler) monitoringOverview(w http.ResponseWriter, r *http.Request, id *identity) {
	params, ok := h.monitoringQueryParams(w, r, "event_id", "from", "to")
	if !ok {
		return
	}
	eventID, ok := h.monitoringEventID(w, params)
	if !ok {
		return
	}
	from, to, ok := h.monitoringWindow(w, params)
	if !ok {
		return
	}
	overview, err := h.monitorSvc.Overview(r.Context(), id.Principal, eventID, from, to)
	if err != nil {
		h.writeMonitoringError(w, r, id, err)
		return
	}
	h.writeJSON(w, http.StatusOK, overview)
}

func (h *Handler) monitoringNodes(w http.ResponseWriter, r *http.Request, id *identity, parts []string) {
	if len(parts) == 0 {
		params, ok := h.monitoringQueryParams(w, r, "event_id", "class", "status", "search", "limit", "offset")
		if !ok {
			return
		}
		eventID, ok := h.monitoringEventID(w, params)
		if !ok {
			return
		}
		limit, offset, ok := h.monitoringLimitOffset(w, params, monitoring.DefaultNodePage, monitoring.MaxNodePage)
		if !ok {
			return
		}
		search := params["search"]
		if len(search) > 128 {
			h.writeError(w, http.StatusBadRequest, "invalid_request", "invalid search")
			return
		}
		list, err := h.monitorSvc.Nodes(r.Context(), id.Principal, eventID, monitoring.NodeFilter{
			Class: params["class"], Status: params["status"], Search: search, Limit: limit, Offset: offset,
		})
		if err != nil {
			h.writeMonitoringError(w, r, id, err)
			return
		}
		h.writeJSON(w, http.StatusOK, list)
		return
	}
	nodeID := parts[0]
	if len(nodeID) > 64 {
		h.writeError(w, http.StatusBadRequest, "invalid_request", "invalid node id")
		return
	}
	if len(parts) == 1 {
		params, ok := h.monitoringQueryParams(w, r, "event_id", "at")
		if !ok {
			return
		}
		eventID, ok := h.monitoringEventID(w, params)
		if !ok {
			return
		}
		at, ok := parseMonitoringInt(params["at"], 0, 1000000000000)
		if !ok {
			h.writeError(w, http.StatusBadRequest, "invalid_request", "invalid at timestamp")
			return
		}
		detail, err := h.monitorSvc.Node(r.Context(), id.Principal, eventID, nodeID, at)
		if err != nil {
			h.writeMonitoringError(w, r, id, err)
			return
		}
		h.writeJSON(w, http.StatusOK, detail)
		return
	}
	if len(parts) == 2 && parts[1] == "metrics" {
		params, ok := h.monitoringQueryParams(w, r, "event_id", "from", "to", "step")
		if !ok {
			return
		}
		eventID, ok := h.monitoringEventID(w, params)
		if !ok {
			return
		}
		from, to, ok := h.monitoringWindow(w, params)
		if !ok {
			return
		}
		step, ok := parseMonitoringInt(params["step"], 0, 3600)
		if !ok {
			h.writeError(w, http.StatusBadRequest, "invalid_request", "invalid step")
			return
		}
		history, err := h.monitorSvc.MetricsHistory(r.Context(), id.Principal, eventID, nodeID, from, to, step)
		if err != nil {
			h.writeMonitoringError(w, r, id, err)
			return
		}
		h.writeJSON(w, http.StatusOK, history)
		return
	}
	h.writeError(w, http.StatusNotFound, "endpoint_not_found", "unknown endpoint")
}

func (h *Handler) monitoringWindows(w http.ResponseWriter, r *http.Request, id *identity) {
	params, ok := h.monitoringQueryParams(w, r, "event_id", "status", "search", "limit", "offset", "at")
	if !ok {
		return
	}
	eventID, ok := h.monitoringEventID(w, params)
	if !ok {
		return
	}
	limit, offset, ok := h.monitoringLimitOffset(w, params, monitoring.MaxNodePage, monitoring.MaxNodePage)
	if !ok {
		return
	}
	search := params["search"]
	if len(search) > 128 {
		h.writeError(w, http.StatusBadRequest, "invalid_request", "invalid search")
		return
	}
	at, ok := parseMonitoringInt(params["at"], 0, 1000000000000)
	if !ok {
		h.writeError(w, http.StatusBadRequest, "invalid_request", "invalid at timestamp")
		return
	}
	wall, err := h.monitorSvc.WindowsWall(r.Context(), id.Principal, eventID, at, monitoring.NodeFilter{
		Status: params["status"], Search: search, Limit: limit, Offset: offset,
	})
	if err != nil {
		h.writeMonitoringError(w, r, id, err)
		return
	}
	h.writeJSON(w, http.StatusOK, wall)
}

func (h *Handler) monitoringTopology(w http.ResponseWriter, r *http.Request, id *identity) {
	params, ok := h.monitoringQueryParams(w, r, "event_id", "at")
	if !ok {
		return
	}
	eventID, ok := h.monitoringEventID(w, params)
	if !ok {
		return
	}
	at, ok := parseMonitoringInt(params["at"], 0, 1000000000000)
	if !ok {
		h.writeError(w, http.StatusBadRequest, "invalid_request", "invalid at timestamp")
		return
	}
	topology, err := h.monitorSvc.Topology(r.Context(), id.Principal, eventID, at)
	if err != nil {
		h.writeMonitoringError(w, r, id, err)
		return
	}
	h.writeJSON(w, http.StatusOK, topology)
}

func (h *Handler) monitoringTimeline(w http.ResponseWriter, r *http.Request, id *identity) {
	params, ok := h.monitoringQueryParams(w, r, "event_id", "from", "to", "limit")
	if !ok {
		return
	}
	eventID, ok := h.monitoringEventID(w, params)
	if !ok {
		return
	}
	from, to, ok := h.monitoringWindow(w, params)
	if !ok {
		return
	}
	limit, _, ok := h.monitoringLimitOffset(w, params, monitoring.DefaultTimelineLimit, monitoring.MaxTimelineLimit)
	if !ok {
		return
	}
	timeline, err := h.monitorSvc.Timeline(r.Context(), id.Principal, eventID, from, to, limit)
	if err != nil {
		h.writeMonitoringError(w, r, id, err)
		return
	}
	h.writeJSON(w, http.StatusOK, timeline)
}
