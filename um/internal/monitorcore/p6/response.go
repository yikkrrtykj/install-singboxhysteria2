package p6

import "strconv"

// The download response contract, expressed as data rather than as an HTTP
// handler: this package never imports net/http.
const (
	// ContentTypeZIP is the download Content-Type.
	ContentTypeZIP = "application/zip"
	// CacheControlNoStore is the no-store download policy. A device bundle is a
	// credential and must never be cached by a browser or an intermediary.
	CacheControlNoStore = "no-store, no-cache, must-revalidate"
	// PragmaNoCache is the HTTP/1.0 companion of CacheControlNoStore.
	PragmaNoCache = "no-cache"
	// ExpiresZero is the "already expired" companion.
	ExpiresZero = "0"
	// DistributionScopeHeader names the lab/production scope a Windows download
	// came from so the client can display the lab warning.
	DistributionScopeHeader = "X-P6-Distribution-Scope"
)

// Header is one ordered response header.
type Header struct {
	Name  string
	Value string
}

// Download is the ordered header set of one P6 attachment. The caller appends
// the monitor-wide security headers; those are not repeated here.
type Download struct {
	ContentType       string
	Filename          string
	Length            int64
	DistributionScope string
}

// Headers renders the headers in the oracle's send order:
// Content-Type, Content-Disposition, Content-Length, [scope],
// Cache-Control, Pragma, Expires.
func (d Download) Headers() []Header {
	headers := []Header{
		{Name: "Content-Type", Value: d.ContentType},
		{Name: "Content-Disposition", Value: `attachment; filename="` + d.Filename + `"`},
		{Name: "Content-Length", Value: strconv.FormatInt(d.Length, 10)},
	}
	if d.DistributionScope != "" {
		headers = append(headers, Header{Name: DistributionScopeHeader, Value: d.DistributionScope})
	}
	headers = append(headers,
		Header{Name: "Cache-Control", Value: CacheControlNoStore},
		Header{Name: "Pragma", Value: PragmaNoCache},
		Header{Name: "Expires", Value: ExpiresZero},
	)
	return headers
}

// ClientBundleDownload is the `/api/v1/clients/bundle` attachment:
// `<name>-<device>-client-bundle.zip`.
func ClientBundleDownload(name, device string, size int64) (Download, error) {
	if !validClientName(name) || !validClientName(device) || size < 0 {
		return Download{}, errBundle()
	}
	return Download{
		ContentType: ContentTypeZIP,
		Filename:    name + "-" + device + "-client-bundle.zip",
		Length:      size,
	}, nil
}

// QualityDownload is the `/api/v1/clients/quality-bundle` attachment:
// `<name>-<device>-quality.zip`.
func QualityDownload(name, device string, size int64) (Download, error) {
	if !validClientName(name) || !validClientName(device) || size < 0 {
		return Download{}, errQuality()
	}
	return Download{
		ContentType: ContentTypeZIP,
		Filename:    name + "-" + device + "-quality.zip",
		Length:      size,
	}, nil
}

// WindowsClientDownload is the `/api/v1/clients/windows-bundle` attachment:
// `<name>-<device>-windows-client.zip` plus the publication scope header.
func WindowsClientDownload(name, device string, size int64, scope string) (Download, error) {
	if !validClientName(name) || !validClientName(device) || size < 0 || !validScope(scope) {
		return Download{}, errWindows()
	}
	return Download{
		ContentType:       ContentTypeZIP,
		Filename:          name + "-" + device + "-windows-client.zip",
		Length:            size,
		DistributionScope: scope,
	}, nil
}

// WindowsSoftwareDownload is the `/api/v1/clients/windows` attachment:
// `p6-windows-<scope>.zip` plus the publication scope header.
func WindowsSoftwareDownload(scope string, size int64) (Download, error) {
	if !validScope(scope) || size < 0 {
		return Download{}, errWindows()
	}
	return Download{
		ContentType:       ContentTypeZIP,
		Filename:          "p6-windows-" + scope + ".zip",
		Length:            size,
		DistributionScope: scope,
	}, nil
}

func validScope(scope string) bool { return scope == "production" || scope == "lab" }
