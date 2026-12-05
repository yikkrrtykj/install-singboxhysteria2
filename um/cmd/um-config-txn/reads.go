package main

// THE READ-ONLY BUSINESS ENTRY POINTS.
//
// These are the commands that replace a jq pipeline or a printf template in the Shell:
//
//	names        get_reality_client_names / get_hy2_client_names
//	list         _list_locked
//	credentials  get_client_credentials
//	render-mihomo cm_render_client_mihomo_yaml
//
// Every one of them is READ-ONLY: no lock, no journal, no reload, no write to any path.
// That is not an implementation detail, it is why they could be added before the commit
// steps were proven -- the dangerous surface stays in the Shell orchestrator.
//
// STDOUT DISCIPLINE. Two of them can carry credential material by design:
//
//	render-mihomo  the YAML contains the client's uuid and password
//	credentials    the pair itself
//
// Both are sanctioned deliveries that already exist in the Shell (`client.export` ships
// the YAML to the user; get_client_credentials' output is captured into shell memory).
// Nothing here widens that boundary: no value is ever accepted through argv, nothing is
// written to a log, and a refusal emits ZERO bytes so a caller that checks the exit code
// cannot mistake an error message for a document.

import (
	"errors"
	"fmt"
	"os"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/configengine"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/configtxn"
)

// inboundTag maps a caller-facing name onto the document's tag. An explicit tag is
// accepted as-is so the Shell's REALITY_INBOUND_TAG / HY2_INBOUND_TAG overrides keep
// working: the library honours those variables, and a hard-coded pair here would be a
// second definition of which inbound is which.
func inboundTag(s string) (string, error) {
	switch s {
	case "reality":
		return configengine.RealityInboundTag, nil
	case "hy2", "hysteria2":
		return configengine.Hysteria2InboundTag, nil
	case "":
		return "", usageError{errors.New("names needs --inbound reality|hy2|<tag>")}
	}
	return s, nil
}

// runNames prints one name per line, in file order, with "" for an unnamed user.
//
// The empty line is load-bearing: install.sh counts unnamed users with `grep -c '^$'` to
// decide whether a legacy migration is needed. Dropping empty names here would make that
// count zero and the migration a silent no-op -- an unnamed account would stay unnamed
// and become unexportable.
func runNames(args []string) error {
	fs := newFlagSet("names")
	configPath := fs.String("config", "", "config to read (never modified)")
	inbound := fs.String("inbound", "", "reality | hy2 | an explicit inbound tag")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *configPath == "" {
		return usageError{errors.New("names needs --config")}
	}
	tag, err := inboundTag(*inbound)
	if err != nil {
		return err
	}
	doc, err := loadDocument(*configPath)
	if err != nil {
		return err
	}
	for _, name := range configengine.ClientNames(doc, tag) {
		if _, err := fmt.Fprintln(os.Stdout, name); err != nil {
			return fmt.Errorf("um-config-txn: writing a name: %w", err)
		}
	}
	return nil
}

// runList prints the merged inventory as one JSON object: {"clients":[...],"truncated":}.
//
// The ordering is byte order under LC_ALL=C, matching `sort` in the worker. It is a
// property of the payload rather than of the transport, so a caller diffing two
// inventories sees the same order the Shell produced.
func runList(args []string) error {
	fs := newFlagSet("list")
	configPath := fs.String("config", "", "config to read (never modified)")
	reserved := fs.String("reserved", "legacy", "the protected account name")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *configPath == "" {
		return usageError{errors.New("list needs --config")}
	}
	doc, err := loadDocument(*configPath)
	if err != nil {
		return err
	}
	list := configengine.ListClients(doc, *reserved)

	// Built as a document rather than through encoding/json, so the printer that already
	// reproduces jq's layout emits it: one printer for every byte this binary writes.
	root := &configengine.Value{Kind: configengine.KindObject}
	clients := &configengine.Value{Kind: configengine.KindArray}
	for _, c := range list.Clients {
		entry := &configengine.Value{Kind: configengine.KindObject}
		entry.SetMember("name", stringValue(c.Name))
		protocols := &configengine.Value{Kind: configengine.KindArray}
		for _, p := range c.Protocols {
			protocols.Items = append(protocols.Items, stringValue(p))
		}
		entry.SetMember("protocols", protocols)
		entry.SetMember("reserved", &configengine.Value{Kind: configengine.KindBool, Bool: c.Reserved})
		entry.SetMember("mutable", &configengine.Value{Kind: configengine.KindBool, Bool: c.Mutable})
		entry.SetMember("source", stringValue(c.Source))
		clients.Items = append(clients.Items, entry)
	}
	root.SetMember("clients", clients)
	root.SetMember("truncated", &configengine.Value{Kind: configengine.KindBool, Bool: list.Truncated})

	if _, err := os.Stdout.Write(configengine.Marshal(root)); err != nil {
		return fmt.Errorf("um-config-txn: writing the inventory: %w", err)
	}
	return nil
}

func stringValue(s string) *configengine.Value {
	return &configengine.Value{Kind: configengine.KindString, String: s}
}

// runCredentials prints the "uuid\npassword" pair get_client_credentials returns.
//
// The two-line form is the frozen interface: every Shell caller reads it with
// `mapfile -t` or `sed -n '1p'/'2p'`, and changing it would silently turn a password into
// a uuid in some caller that never parsed it. It is emitted with Fprintln rather than a
// single formatted string so a credential containing '%' is data, not a format.
func runCredentials(args []string) error {
	fs := newFlagSet("credentials")
	configPath := fs.String("config", "", "config holding the credential")
	name := fs.String("name", "", "client name")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *configPath == "" || *name == "" {
		return usageError{errors.New("credentials needs --config and --name")}
	}
	doc, err := loadDocument(*configPath)
	if err != nil {
		return err
	}
	cred, err := configengine.GetCredentials(doc, *name)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintln(os.Stdout, cred.UUID); err != nil {
		return fmt.Errorf("um-config-txn: writing the credential: %w", err)
	}
	if _, err := fmt.Fprintln(os.Stdout, cred.Password); err != nil {
		return fmt.Errorf("um-config-txn: writing the credential: %w", err)
	}
	return nil
}

// runRenderMihomo prints the canonical Mihomo YAML for one client.
//
// The credential is read from the DOCUMENT, not from the caller: this command has no
// credential flag at all. That is stronger than the Shell, which accepts the pair as
// arguments to keep it out of jq's argv, and it removes the class of bug where a stale
// pair is rendered against a live document. RenderMihomo still cross-checks the two, so
// the invariant holds whichever side supplies them.
func runRenderMihomo(args []string) error {
	fs := newFlagSet("render-mihomo")
	configPath := fs.String("config", "", "server config to read (never modified)")
	statePath := fs.String("state", "", "the installer's state file (/root/sbox/config)")
	name := fs.String("name", "", "client name")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *configPath == "" || *statePath == "" || *name == "" {
		return usageError{errors.New("render-mihomo needs --config, --state and --name")}
	}
	doc, err := loadDocument(*configPath)
	if err != nil {
		return err
	}
	// The consistency gate runs BEFORE the credential read, in the order the Shell runs
	// it: `candidate_problems` first, `get_client_credentials` second. The order is the
	// classification, not a detail. A client that exists in one inbound only fails BOTH
	// checks, and whichever runs first decides what the caller is told -- and, more
	// importantly, whether this is exit 3 (this document is not renderable) or exit 1
	// (the engine broke). Reporting a wrong configuration as an engine failure sends an
	// operator to the binary instead of to the config.
	if ok, problems, err := configengine.Consistent(doc); err != nil {
		return fmt.Errorf("um-config-txn: the configuration could not be audited: %w", err)
	} else if !ok {
		return fmt.Errorf("%w: the configuration is inconsistent (%s)",
			configengine.ErrCandidateNotGenerated, configtxn.SummariseProblems(problems))
	}
	stateData, err := os.ReadFile(*statePath)
	if err != nil {
		// The path is not a credential and the error is the useful part: a missing state
		// file is the most likely cause of a failed render on a real host.
		return fmt.Errorf("um-config-txn: reading the state file %s: %w", *statePath, err)
	}
	input, err := configengine.BuildMihomoInput(doc, configengine.ParseStateValues(stateData), *name)
	if err != nil {
		return err
	}
	yaml, err := configengine.RenderMihomo(doc, *name, input)
	if err != nil {
		// A render refusal is a decision about a well-formed document, so it keeps the
		// exit-3 contract: analysed and refused, nothing produced.
		return fmt.Errorf("%w: %v", configengine.ErrCandidateNotGenerated, err)
	}
	if _, err := os.Stdout.Write(yaml); err != nil {
		return fmt.Errorf("um-config-txn: writing the YAML: %w", err)
	}
	return nil
}
