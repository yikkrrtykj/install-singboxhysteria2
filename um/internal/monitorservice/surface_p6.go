package monitorservice

// The P6 delivery surface: probe lifecycle, the private client bundle, the Windows
// package/software downloads and the quality package.
//
// Every handler follows the oracle's order: validate the closed request shape, take
// the one bundle slot, require the FRESH management gate, read the artifact or
// publication, then dispatches the credential RPC. The response bytes are the same
// root-published material the Python server serves; nothing here re-implements the
// p6 readers, their DAC rules or their digests.

import (
	"context"
	"errors"
	"io"
	"net/http"
	"regexp"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/e3broker"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/e3rpc"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/monitorweb"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/p6"
)

var (
	p6NamePattern      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$`)
	p6ProbeIDPattern   = regexp.MustCompile(`^[a-z0-9-]{1,64}$`)
	p6ServerIDPattern  = regexp.MustCompile(`^[0-9a-f]{32}$`)
	p6CertPattern      = regexp.MustCompile(`^[0-9a-f]{64}$`)
	p6LabelPattern     = regexp.MustCompile(`^[ -~]{1,64}$`)
	p6LabelPatternFull = regexp.MustCompile(`^[ -~]{0,64}$`)
	p6IdemPattern      = regexp.MustCompile(`^[A-Za-z0-9._:-]{16,128}$`)
	p6IngestPattern    = regexp.MustCompile(`^https://(?:[0-9.]+|\[[0-9a-fA-F:]+\]):[0-9]+/api/v1/remote-probes/ingest$`)
)

// mountP6 mounts the eight P6 routes behind the pipeline's session/CSRF/step-up
// gates. The route table supplies each operation name.
func mountP6(deps *monitorweb.Deps, components *Components) {
	for _, operation := range []string{"probe.list", "probe.enroll", "probe.revoke",
		"probe.resume", "client.bundle", "windows.download", "windows.bundle",
		"quality.bundle"} {
		op := operation
		deps.Handlers[monitorweb.HandlerKey(monitorweb.Gated{
			Family: monitorweb.FamilyP6, Operation: op})] =
			func(inbound *monitorweb.Inbound, _ monitorweb.Gated) monitorweb.Response {
				return p6Response(components, inbound, op)
			}
	}
}

func p6Response(components *Components, inbound *monitorweb.Inbound, op string) monitorweb.Response {
	actor := actorFor(inbound.Session, components.Auth, true)
	switch op {
	case "windows.download":
		return windowsDownload(components, inbound)
	case "windows.bundle":
		return windowsClientBundle(components, inbound, actor)
	case "quality.bundle":
		return qualityBundle(components, inbound, actor)
	}
	body, ok := decodeObject(inbound.Body)
	if !ok {
		return p6Failure("E_P6_SCHEMA")
	}
	if refusal := validateP6Body(op, body, inbound); refusal != nil {
		return *refusal
	}
	if components.Management == nil {
		return e3Unavailable("the E3 adapter is not wired in this build")
	}
	if op == "client.bundle" {
		return clientBundle(components, body, actor)
	}
	verdict, err := components.Management.P6Request(context.Background(), op,
		authoredP6Payload(op, body, inbound), actor)
	if err != nil {
		return mapP6Error(err, "E_P6_UNAVAILABLE")
	}
	if verdict == nil {
		return p6Failure("E_P6_UNAVAILABLE")
	}
	if okValue, _ := verdict["ok"].(bool); !okValue {
		return p6Failure(helperCode(verdict))
	}
	data, _ := verdict["data"].(map[string]any)
	switch op {
	case "probe.list":
		devices, refusal := publicDevices(data)
		if refusal != nil {
			return *refusal
		}
		return monitorweb.Response{Status: 200, Payload: map[string]any{
			"ok": true, "data": devices}}
	case "probe.enroll", "probe.resume":
		device, refusal := publicDevice(data)
		if refusal != nil {
			return *refusal
		}
		return monitorweb.Response{Status: 200, Payload: map[string]any{
			"ok": true, "data": device}}
	case "probe.revoke":
		revoked, _ := data["revoked"].(bool)
		count, countOK := data["count"].(float64)
		if !revoked || !countOK || count < 0 || count > 4096 || count != float64(int64(count)) {
			return p6Failure("E_P6_BUNDLE")
		}
		return monitorweb.Response{Status: 200, Payload: map[string]any{
			"ok": true, "data": map[string]any{"revoked": true, "count": int64(count)}}}
	}
	return p6Failure("E_P6_UNAVAILABLE")
}

// validateP6Body is the oracle's closed request-shape check. It returns a refusal
// response (never an error string) so the caller cannot accidentally continue.
func validateP6Body(op string, body map[string]any, inbound *monitorweb.Inbound) *monitorweb.Response {
	name, nameOK := body["name"].(string)
	if !nameOK || !p6NamePattern.MatchString(name) {
		refusal := p6Failure("E_P6_SCHEMA")
		return &refusal
	}
	if name == ReservedName {
		refusal := p6Failure("E_RESERVED_NAME")
		return &refusal
	}
	required := map[string][]string{
		"probe.list":     {"name"},
		"probe.enroll":   {"name", "device", "site_label", "path_label"},
		"probe.revoke":   {"name", "device", "probe_id"},
		"probe.resume":   {"name", "device"},
		"client.bundle":  {"name", "device"},
		"windows.bundle": {"name", "device"},
		"quality.bundle": {"name", "device"},
	}
	allowed := map[string]bool{}
	for _, field := range required[op] {
		allowed[field] = true
		if _, present := body[field]; !present {
			refusal := p6Failure("E_P6_SCHEMA")
			return &refusal
		}
	}
	if op == "probe.list" {
		allowed["cursor"] = true
		if cursor, present := body["cursor"]; present {
			text, ok := cursor.(string)
			if !ok || !p6ProbeIDPattern.MatchString(text) {
				refusal := p6Failure("E_P6_SCHEMA")
				return &refusal
			}
		}
	}
	for key := range body {
		if !allowed[key] {
			refusal := p6Failure("E_P6_SCHEMA")
			return &refusal
		}
	}
	for _, field := range []string{"device", "site_label", "path_label"} {
		if value, present := body[field]; present {
			text, ok := value.(string)
			if !ok {
				refusal := p6Failure("E_P6_SCHEMA")
				return &refusal
			}
			if field == "device" && !p6NamePattern.MatchString(text) {
				refusal := p6Failure("E_P6_SCHEMA")
				return &refusal
			}
			if field != "device" && (op != "probe.enroll" || !p6LabelPattern.MatchString(text)) {
				refusal := p6Failure("E_P6_SCHEMA")
				return &refusal
			}
		}
	}
	if probeID, present := body["probe_id"]; present {
		text, ok := probeID.(string)
		if !ok || !p6ProbeIDPattern.MatchString(text) {
			refusal := p6Failure("E_P6_SCHEMA")
			return &refusal
		}
	}
	idem := inbound.IdempotencyKey
	if op == "probe.enroll" {
		if !p6IdemPattern.MatchString(idem) || len(idem) < 16 {
			refusal := p6Failure("E_P6_SCHEMA")
			return &refusal
		}
	} else if idem != "" {
		refusal := p6Failure("E_P6_SCHEMA")
		return &refusal
	}
	return nil
}

// authoredP6Payload includes the validated Idempotency-Key for enroll only.
func authoredP6Payload(op string, body map[string]any, inbound *monitorweb.Inbound) map[string]any {
	payload := map[string]any{}
	for key, value := range body {
		payload[key] = value
	}
	if op == "probe.enroll" {
		payload["idempotency_key"] = inbound.IdempotencyKey
	}
	return payload
}

func helperCode(verdict map[string]any) string {
	if errorBody, ok := verdict["error"].(map[string]any); ok {
		if code, ok := errorBody["code"].(string); ok && code != "" {
			return code
		}
	}
	return "E_P6_UNAVAILABLE"
}

func publicDevices(data map[string]any) (map[string]any, *monitorweb.Response) {
	rows, ok := data["devices"].([]any)
	if !ok || len(rows) > 64 {
		refusal := p6Failure("E_P6_BUNDLE")
		return nil, &refusal
	}
	public := make([]map[string]any, 0, len(rows))
	for _, raw := range rows {
		row, ok := raw.(map[string]any)
		if !ok {
			refusal := p6Failure("E_P6_BUNDLE")
			return nil, &refusal
		}
		device, refusal := publicDevice(row)
		if refusal != nil {
			return nil, refusal
		}
		public = append(public, device)
	}
	cursor := data["next_cursor"]
	if cursor != nil {
		text, ok := cursor.(string)
		if !ok || !p6ProbeIDPattern.MatchString(text) {
			refusal := p6Failure("E_P6_BUNDLE")
			return nil, &refusal
		}
	}
	return map[string]any{"devices": public, "next_cursor": cursor}, nil
}

// publicDevice projects the closed public device row. Every pattern is checked:
// a malformed helper row is E_P6_BUNDLE, never echoed.
func publicDevice(row map[string]any) (map[string]any, *monitorweb.Response) {
	refuse := func() (map[string]any, *monitorweb.Response) {
		refusal := p6Failure("E_P6_BUNDLE")
		return nil, &refusal
	}
	text := func(field string) (string, bool) {
		value, ok := row[field].(string)
		return value, ok
	}
	name, ok := text("name")
	if !ok || !p6NamePattern.MatchString(name) {
		return refuse()
	}
	device, ok := text("device")
	if !ok || !p6NamePattern.MatchString(device) {
		return refuse()
	}
	probeID, ok := text("probe_id")
	if !ok || !p6ProbeIDPattern.MatchString(probeID) {
		return refuse()
	}
	serverID, ok := text("server_id")
	if !ok || !p6ServerIDPattern.MatchString(serverID) {
		return refuse()
	}
	certificate, ok := text("certificate_sha256")
	if !ok || !p6CertPattern.MatchString(certificate) {
		return refuse()
	}
	desired, ok := text("desired")
	if !ok || (desired != "active" && desired != "revoked") {
		return refuse()
	}
	verified, ok := text("verified")
	if !ok || (verified != "pending" && verified != "active" && verified != "revoked") {
		return refuse()
	}
	var epoch any
	if rawEpoch, present := row["verified_epoch"]; present && rawEpoch != nil {
		number, ok := rawEpoch.(float64)
		if !ok || number < 0 || number != float64(int64(number)) {
			return refuse()
		}
		epoch = int64(number)
	}
	endpoint, ok := text("ingest_url")
	if !ok || len(endpoint) > 256 || !p6IngestPattern.MatchString(endpoint) {
		return refuse()
	}
	labels := map[string]string{}
	for _, field := range []string{"site_label", "path_label"} {
		value := ""
		if raw, present := row[field]; present {
			text, ok := raw.(string)
			if !ok || !p6LabelPatternFull.MatchString(text) {
				return refuse()
			}
			value = text
		}
		labels[field] = value
	}
	return map[string]any{"name": name, "device": device, "probe_id": probeID,
		"server_id": serverID, "certificate_sha256": certificate,
		"desired": desired, "verified": verified, "verified_epoch": epoch,
		"ingest_url": endpoint, "site_label": labels["site_label"],
		"path_label": labels["path_label"]}, nil
}

// clientBundle is the private client.bundle read: artifact first, then one RPC.
func clientBundle(components *Components, body map[string]any, actor map[string]string) monitorweb.Response {
	if !components.acquireP6Slot() {
		return bundleBusy()
	}
	defer components.releaseP6Slot()
	if err := components.Management.RequireExportReady(); err != nil {
		return mapP6Error(err, "E_P6_UNAVAILABLE")
	}
	manifest, generic, err := p6.NewArtifactStore(components.Config.P6ArtifactDir).ReadArtifact()
	if err != nil {
		return mapP6Error(err, "E_P6_ARTIFACT")
	}
	name, _ := body["name"].(string)
	device, _ := body["device"].(string)
	parts, err := p6.ClientBundleParts(context.Background(), components.Management,
		name, device, actor)
	if err != nil {
		return mapP6Error(err, "E_P6_UNAVAILABLE")
	}
	content, err := p6.AssembleBundle(name, device, parts, generic)
	if err != nil {
		return mapP6Error(err, "E_P6_BUNDLE")
	}
	download, err := p6.ClientBundleDownload(name, device, int64(len(content)))
	if err != nil {
		return p6Failure("E_P6_BUNDLE")
	}
	_ = manifest
	return downloadResponse(download, content, "")
}

func windowsDownload(components *Components, inbound *monitorweb.Inbound) monitorweb.Response {
	body, ok := decodeObject(inbound.Body)
	if !ok || len(body) != 0 || inbound.IdempotencyKey != "" {
		return p6Failure("E_P6_SCHEMA")
	}
	if components.Management == nil {
		return e3Unavailable("the E3 adapter is not wired in this build")
	}
	if !components.acquireP6Slot() {
		return bundleBusy()
	}
	defer components.releaseP6Slot()
	if err := components.Management.RequireExportReady(); err != nil {
		return mapP6Error(err, "E_QUALITY_UNAVAILABLE")
	}
	manifest, _, err := p6.NewArtifactStore(components.Config.P6ArtifactDir).ReadArtifact()
	if err != nil {
		return mapP6Error(err, "E_P6_ARTIFACT")
	}
	release, err := p6.OpenRelease(&manifest, components.Config.P6DistributionRoot)
	if err != nil {
		return mapP6Error(err, "E_P6_WINDOWS_UNAVAILABLE")
	}
	defer release.Close()
	content, err := io.ReadAll(io.LimitReader(release, release.Size()+1))
	if err != nil || int64(len(content)) != release.Size() {
		return p6Failure("E_P6_WINDOWS_UNAVAILABLE")
	}
	download, err := p6.WindowsSoftwareDownload(release.Manifest().Scope, release.Size())
	if err != nil {
		return p6Failure("E_P6_WINDOWS_UNAVAILABLE")
	}
	return downloadResponse(download, content, "")
}

func windowsClientBundle(components *Components, inbound *monitorweb.Inbound,
	actor map[string]string) monitorweb.Response {
	body, ok := decodeObject(inbound.Body)
	if !ok {
		return p6Failure("E_P6_SCHEMA")
	}
	if refusal := validateP6Body("windows.bundle", body, inbound); refusal != nil {
		return *refusal
	}
	if components.Management == nil {
		return e3Unavailable("the E3 adapter is not wired in this build")
	}
	if !components.acquireP6Slot() {
		return bundleBusy()
	}
	defer components.releaseP6Slot()
	if err := components.Management.RequireExportReady(); err != nil {
		return mapP6Error(err, "E_P6_WINDOWS_UNAVAILABLE")
	}
	manifest, generic, err := p6.NewArtifactStore(components.Config.P6ArtifactDir).ReadArtifact()
	if err != nil {
		return mapP6Error(err, "E_P6_ARTIFACT")
	}
	release, err := p6.OpenRelease(&manifest, components.Config.P6DistributionRoot)
	if err != nil {
		return mapP6Error(err, "E_P6_WINDOWS_UNAVAILABLE")
	}
	defer release.Close()
	distribution := release.Manifest()
	if err := p6.RequireClientPackage(release, distribution); err != nil {
		return p6Failure("E_P6_WINDOWS_UNAVAILABLE")
	}
	name, _ := body["name"].(string)
	device, _ := body["device"].(string)
	parts, err := p6.ClientBundleParts(context.Background(), components.Management,
		name, device, actor)
	if err != nil {
		return mapP6Error(err, "E_P6_UNAVAILABLE")
	}
	bundle, err := p6.AssembleBundle(name, device, parts, generic)
	if err != nil {
		return p6Failure("E_P6_BUNDLE")
	}
	yaml, err := p6.YAMLFromParts(parts)
	if err != nil {
		return p6Failure("E_P6_WINDOWS_UNAVAILABLE")
	}
	pkg, err := p6.NewWindowsClientPackage(release, distribution, bundle,
		name+"-mihomo.yaml", yaml)
	if err != nil {
		return p6Failure("E_P6_WINDOWS_UNAVAILABLE")
	}
	defer pkg.Close()
	buffer := make([]byte, 0, pkg.Size())
	writer := &sliceWriter{target: &buffer}
	if _, err := pkg.WriteTo(writer); err != nil {
		return p6Failure("E_P6_WINDOWS_UNAVAILABLE")
	}
	download, err := p6.WindowsClientDownload(name, device, int64(len(buffer)),
		distribution.Scope)
	if err != nil {
		return p6Failure("E_P6_WINDOWS_UNAVAILABLE")
	}
	return downloadResponse(download, buffer, "")
}

func qualityBundle(components *Components, inbound *monitorweb.Inbound,
	actor map[string]string) monitorweb.Response {
	body, ok := decodeObject(inbound.Body)
	if !ok {
		return p6Failure("E_P6_SCHEMA")
	}
	if refusal := validateP6Body("quality.bundle", body, inbound); refusal != nil {
		return *refusal
	}
	if components.Management == nil {
		return e3Unavailable("the E3 adapter is not wired in this build")
	}
	if !components.acquireP6Slot() {
		return bundleBusy()
	}
	defer components.releaseP6Slot()
	if err := components.Management.RequireExportReady(); err != nil {
		return mapP6Error(err, "E_QUALITY_UNAVAILABLE")
	}
	name, _ := body["name"].(string)
	device, _ := body["device"].(string)
	recipient, err := p6.OpenRecipient(name, device, components.Config.P6QualityRoot)
	if err != nil {
		return mapP6Error(err, "E_QUALITY_UNAVAILABLE")
	}
	defer recipient.Close()
	parts, err := p6.ClientBundleParts(context.Background(), components.Management,
		name, device, actor)
	if err != nil {
		return mapP6Error(err, "E_QUALITY_UNAVAILABLE")
	}
	yaml, err := p6.YAMLFromParts(parts)
	if err != nil {
		return p6Failure("E_QUALITY_UNAVAILABLE")
	}
	content, err := p6.PackageQuality(recipient, string(yaml))
	if err != nil {
		return p6Failure("E_QUALITY_UNAVAILABLE")
	}
	download, err := p6.QualityDownload(name, device, int64(len(content)))
	if err != nil {
		return p6Failure("E_QUALITY_UNAVAILABLE")
	}
	return downloadResponse(download, content, "")
}

func downloadResponse(download p6.Download, content []byte, contentType string) monitorweb.Response {
	headers := make([][2]string, 0, 8)
	for _, header := range download.Headers() {
		headers = append(headers, [2]string{header.Name, header.Value})
	}
	if contentType == "" {
		contentType = download.ContentType
	}
	return monitorweb.Response{Status: 200, Raw: content,
		ContentType: contentType, Headers: headers}
}

func bundleBusy() monitorweb.Response {
	return monitorweb.Response{Status: http.StatusTooManyRequests,
		Payload: map[string]any{"ok": false, "code": "bundle_busy",
			"error": "try again later"}}
}

// p6Failure is the oracle's closed P6 refusal document.
func p6Failure(code string) monitorweb.Response {
	status, ok := p6.HTTPStatus(p6.Code(code))
	if !ok {
		status = 503
	}
	retriable := code == "E_P6_LIVE_UNCONFIRMED" || code == "E_P6_UNAVAILABLE" ||
		code == "E_P6_CONFIRM_PENDING" || code == "E_P6_BUSY" || code == "E_LOCK"
	if code == "E_P6_SCHEMA" || code == "E_RESERVED_NAME" {
		// The oracle's schema/reserved refusals are closed 4xx with no retry.
		retriable = false
	}
	return monitorweb.Response{Status: status, Payload: map[string]any{
		"ok": false, "code": code, "error": "P6 operation unavailable",
		"retriable": retriable}}
}

// mapP6Error turns a helper/transport/artifact failure into the closed document.
// A connect-stage transport failure is E3-unavailable; any later stage is
// result_unknown because the helper may already have acted.
func mapP6Error(err error, fallback string) monitorweb.Response {
	var unavailable *e3broker.BrokerUnavailable
	if errors.As(err, &unavailable) {
		return e3Unavailable(unavailable.Reason)
	}
	var transport *e3rpc.TransportError
	if errors.As(err, &transport) {
		if transport.Stage == "connect" {
			return e3Unavailable("the privileged helper is unreachable")
		}
		return monitorweb.Response{Status: 504, Payload: map[string]any{
			"ok": false, "code": "result_unknown", "error": "retry explicitly",
			"uncertain": true, "retriable": true}}
	}
	var refusal *p6.HelperRefusal
	if errors.As(err, &refusal) {
		return p6Failure(refusal.Code)
	}
	if code, ok := p6.CodeOf(err); ok {
		return p6Failure(string(code))
	}
	return p6Failure(fallback)
}

// sliceWriter appends to a byte slice; it exists so the streaming package does
// not need to know the response type.
type sliceWriter struct{ target *[]byte }

func (w *sliceWriter) Write(chunk []byte) (int, error) {
	*w.target = append(*w.target, chunk...)
	return len(chunk), nil
}
