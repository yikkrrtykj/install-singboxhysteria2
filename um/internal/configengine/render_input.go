package configengine

// COMPOSING THE RENDER INPUT FROM THE TWO REAL SOURCES.
//
// RenderMihomo takes a MihomoInput rather than reading files, on purpose: the server
// document and /root/sbox/config are different files and mixing them produces a
// plausible but wrong YAML. This file is the one place that knows which value comes from
// which source, so the CLI and any later caller cannot get that mapping wrong twice.
//
// Every read below reproduces a specific jq expression in cm_render_client_mihomo_yaml:
//
//	reality_port        .inbounds[] | select(.tag=="vless-in") | .listen_port
//	reality_server_name .inbounds[] | select(.tag=="vless-in") | .tls.server_name
//	short_id            .inbounds[] | select(.tag=="vless-in") | .tls.reality.short_id[0]
//	hysteria2_port      .inbounds[] | select(.tag=="hy2-in")  | .listen_port

import "fmt"

// BuildMihomoInput reads the five document-derived values and pairs them with the state
// file values already parsed.
//
// Absent fields become the empty string, which RenderMihomo refuses. The Shell instead
// lets `jq -r` print the literal null into the YAML, producing a config that fails to
// load -- a difference that is recorded in the renderer's own comment rather than
// silently reproduced here.
func BuildMihomoInput(doc *Value, state StateValues, name string) (MihomoInput, error) {
	cred, err := GetCredentials(doc, name)
	if err != nil {
		return MihomoInput{}, err
	}
	reality := firstInboundWithTag(doc, RealityInboundTag)
	hysteria2 := firstInboundWithTag(doc, Hysteria2InboundTag)
	if reality == nil || hysteria2 == nil {
		// RenderMihomo would refuse on the empty values a moment later, but the reason
		// here is the real one -- an inbound is missing -- and a caller reading the
		// message should not have to infer it from "a required field is empty".
		return MihomoInput{}, fmt.Errorf(
			"configengine: the document is missing the %s or %s inbound", RealityInboundTag, Hysteria2InboundTag)
	}

	return MihomoInput{
		Credentials: cred,
		// listen_port may be a number, so RawText is the jq -r rendering of it; a string
		// port stays itself.
		RealityPort:       reality.Get("listen_port").RawText(),
		RealityServerName: reality.Get("tls").Get("server_name").RawText(),
		ShortID:           firstArrayItem(reality.Get("tls").Get("reality").Get("short_id")),
		Hysteria2Port:     hysteria2.Get("listen_port").RawText(),
		State: StateFileValues{
			ServerIP:      state.ServerIP,
			PublicKey:     state.PublicKey,
			Hysteria2Name: state.Hysteria2Name,
			Hopping:       state.Hopping,
			HoppingStart:  state.HoppingStart,
			HoppingEnd:    state.HoppingEnd,
		},
	}, nil
}

// firstArrayItem is `[0]` as jq applies it: an element of an array, and no answer at all
// for anything that is not an array. Indexing a string or an object would be a type
// error in jq, so "no answer" is the honest outcome rather than the first byte or member.
func firstArrayItem(v *Value) string {
	if !v.IsArray() || len(v.Items) == 0 {
		return ""
	}
	return v.Items[0].RawText()
}
