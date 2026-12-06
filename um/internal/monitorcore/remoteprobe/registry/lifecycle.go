package registry

// The four lifecycle operations (enroll / revoke / resume / listing) and the
// fresh sensitive export read. Every mutation is idempotent by enrollment
// digest; a revoked slot remains a permanent tombstone that a replay reconciles
// but never revives.

import (
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"regexp"
	"sort"
)

// Enroll registers one (name, device, client generation) slot with a fresh
// random probe identity and key, publishes the registry authority, and proves
// the running Monitor accepts the new identity.
func (p *Provisioner) Enroll(name, device, generation, idempotencyKey, siteLabel, pathLabel string) (PublicRecord, error) {
	for _, check := range []struct {
		pattern *regexp.Regexp
		value   string
	}{
		{nameRE, name},
		{nameRE, device},
		{hex64RE, generation},
		{idempotencyRE, idempotencyKey},
		{provisionLabelRE, siteLabel},
		{provisionLabelRE, pathLabel},
	} {
		if !check.pattern.MatchString(check.value) {
			return PublicRecord{}, provisionError(ErrSchema)
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	unlock, err := p.lock(filepath.Join(p.stateDir, "provision.lock"), 0o600, 0)
	if err != nil {
		return PublicRecord{}, err
	}
	defer unlock()
	if err := p.cleanStaging(); err != nil {
		return PublicRecord{}, err
	}
	binding, err := p.readBinding()
	if err != nil {
		return PublicRecord{}, err
	}
	state, err := p.load(&binding)
	if err != nil {
		return PublicRecord{}, err
	}
	enrollment, err := sha256Hex(idempotencyKey)
	if err != nil {
		return PublicRecord{}, provisionError(ErrSchema)
	}
	semantic := []string{name, device, generation, siteLabel, pathLabel}
	var record *Record
	for _, existing := range state.Records {
		if existing.Enrollment == enrollment {
			if existing.Name != semantic[0] || existing.Device != semantic[1] ||
				existing.ClientGeneration != semantic[2] ||
				existing.SiteLabel != semantic[3] || existing.PathLabel != semantic[4] {
				return PublicRecord{}, provisionError(ErrIdempotencyConflict)
			}
			record = existing
			break
		}
	}
	if record == nil {
		for _, existing := range state.Records {
			if existing.Name == name && existing.Device == device &&
				existing.ClientGeneration == generation {
				return PublicRecord{}, provisionError(ErrDeviceExists)
			}
		}
		if len(state.Records) >= p.maxRecords {
			return PublicRecord{}, provisionError(ErrCapacity)
		}
		active := 0
		own := map[string]struct{}{}
		for _, existing := range state.Records {
			if existing.Desired == "active" {
				active++
			}
			own[existing.ProbeID] = struct{}{}
		}
		registryRows, err := p.readRegistry()
		if err != nil {
			return PublicRecord{}, err
		}
		manual := 0
		for _, row := range registryRows {
			if _, managed := own[row.ProbeID]; !managed {
				manual++
			}
		}
		if active+manual >= p.maxIdentities {
			return PublicRecord{}, provisionError(ErrCapacity)
		}
		token, err := randomHex(16)
		if err != nil {
			return PublicRecord{}, provisionError(ErrSchema)
		}
		probeID := "p6-" + token
		if _, collision := own[probeID]; collision {
			return PublicRecord{}, provisionError(ErrIdentityCollision)
		}
		for _, row := range registryRows {
			if row.ProbeID == probeID {
				return PublicRecord{}, provisionError(ErrIdentityCollision)
			}
		}
		if lexists(filepath.Join(p.keyDir, probeID+".key")) {
			return PublicRecord{}, provisionError(ErrIdentityCollision)
		}
		secret, err := randomHex(32)
		if err != nil {
			return PublicRecord{}, provisionError(ErrSchema)
		}
		record = &Record{
			Name:             name,
			Device:           device,
			ClientGeneration: generation,
			Enrollment:       enrollment,
			ProbeID:          probeID,
			Secret:           secret,
			SiteLabel:        siteLabel,
			PathLabel:        pathLabel,
			Desired:          "active",
			Verified:         "pending",
		}
		state.Records = append(state.Records, record)
		if err := p.save(state); err != nil {
			return PublicRecord{}, err
		}
		p.fault("intent_durable")
	}
	// Replaying a revoked enrollment reconciles revocation; never revive.
	if err := p.publish(state); err != nil {
		return PublicRecord{}, err
	}
	if err := p.confirm(state, []*Record{record}); err != nil {
		return PublicRecord{}, err
	}
	return p.public(state, record), nil
}

// Revoke retires matching ledger rows. Selected rows first become durable
// `revoked/pending` intents, then the retirement is proven and the key file is
// removed; a retry finishes the same tombstone without reactivating anything.
func (p *Provisioner) Revoke(name string, opts RevokeOptions) (RevokeResult, error) {
	if err := requirePattern(nameRE, name); err != nil {
		return RevokeResult{}, err
	}
	if opts.Device != nil {
		if err := requirePattern(nameRE, *opts.Device); err != nil {
			return RevokeResult{}, err
		}
	}
	if opts.Generation != nil {
		if err := requirePattern(hex64RE, *opts.Generation); err != nil {
			return RevokeResult{}, err
		}
	}
	if opts.ProbeID != nil {
		if err := requirePattern(provisionProbeRE, *opts.ProbeID); err != nil {
			return RevokeResult{}, err
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	unlock, err := p.lock(filepath.Join(p.stateDir, "provision.lock"), 0o600, 0)
	if err != nil {
		return RevokeResult{}, err
	}
	defer unlock()
	if err := p.cleanStaging(); err != nil {
		return RevokeResult{}, err
	}
	state, err := p.load(nil)
	if err != nil {
		return RevokeResult{}, err
	}
	if state == nil {
		if opts.ProbeID != nil {
			return RevokeResult{}, provisionError(ErrNotEnrolled)
		}
		return RevokeResult{Revoked: true, Count: 0}, nil
	}
	rows := make([]*Record, 0)
	for _, record := range state.Records {
		if record.Name != name {
			continue
		}
		if opts.Device != nil && record.Device != *opts.Device {
			continue
		}
		if opts.Generation != nil && record.ClientGeneration != *opts.Generation {
			continue
		}
		if opts.ProbeID != nil && record.ProbeID != *opts.ProbeID {
			continue
		}
		rows = append(rows, record)
	}
	if opts.ProbeID != nil && len(rows) == 0 {
		return RevokeResult{}, provisionError(ErrNotEnrolled)
	}
	for _, record := range rows {
		if record.Desired != "revoked" {
			record.Desired = "revoked"
			record.Verified = "pending"
			record.VerifiedEpoch = nil
		}
	}
	if err := p.save(state); err != nil {
		return RevokeResult{}, err
	}
	p.fault("intent_durable")
	if err := p.publish(state); err != nil {
		return RevokeResult{}, err
	}
	pending := make([]*Record, 0, len(rows))
	for _, record := range rows {
		if record.Verified == "pending" {
			pending = append(pending, record)
		}
	}
	confirming := pending
	if len(confirming) > p.maxConfirmations {
		confirming = confirming[:p.maxConfirmations]
	}
	if len(pending) == 0 && len(rows) > 0 {
		// Already-confirmed tombstones cannot be republished as live
		// identities. Fresh proof of the selected retirement representative
		// still checks the running Monitor on retry.
		confirming = rows[len(rows)-1:]
	}
	if err := p.confirm(state, confirming); err != nil {
		return RevokeResult{}, err
	}
	if len(pending) > p.maxConfirmations {
		return RevokeResult{}, provisionError(ErrConfirmPending)
	}
	return RevokeResult{Revoked: true, Count: len(rows)}, nil
}

// Listing returns one bounded page of tombstones for one operator name, ordered
// by probe_id with an exclusive cursor. Every response stays well below the
// 64-KiB RPC frame cap even after lifetime tombstones accumulate.
func (p *Provisioner) Listing(name string, cursor *string) (Listing, error) {
	if err := requirePattern(nameRE, name); err != nil {
		return Listing{}, err
	}
	if cursor != nil {
		if err := requirePattern(provisionProbeRE, *cursor); err != nil {
			return Listing{}, err
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	unlock, err := p.lock(filepath.Join(p.stateDir, "provision.lock"), 0o600, 0)
	if err != nil {
		return Listing{}, err
	}
	defer unlock()
	state, err := p.load(nil)
	if err != nil {
		return Listing{}, err
	}
	rows := make([]*Record, 0)
	if state != nil {
		for _, record := range state.Records {
			if record.Name != name {
				continue
			}
			if cursor != nil && record.ProbeID <= *cursor {
				continue
			}
			rows = append(rows, record)
		}
	}
	sort.Slice(rows, func(left, right int) bool { return rows[left].ProbeID < rows[right].ProbeID })
	page := rows
	if len(page) > 64 {
		page = page[:64]
	}
	listing := Listing{Devices: make([]PublicRecord, 0, len(page))}
	for _, record := range page {
		listing.Devices = append(listing.Devices, p.public(state, record))
	}
	if len(rows) > 64 {
		next := page[len(page)-1].ProbeID
		listing.NextCursor = &next
	}
	return listing, nil
}

// Resume is explicit recovery after the browser loses an enrollment key. It
// reconciles only an existing current-generation live intent: no new identity,
// changed labels/key, or revoked-intent resurrection.
func (p *Provisioner) Resume(name, device, generation string) (PublicRecord, error) {
	if err := requirePattern(nameRE, name); err != nil {
		return PublicRecord{}, err
	}
	if err := requirePattern(nameRE, device); err != nil {
		return PublicRecord{}, err
	}
	if err := requirePattern(hex64RE, generation); err != nil {
		return PublicRecord{}, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	unlock, err := p.lock(filepath.Join(p.stateDir, "provision.lock"), 0o600, 0)
	if err != nil {
		return PublicRecord{}, err
	}
	defer unlock()
	binding, err := p.readBinding()
	if err != nil {
		return PublicRecord{}, err
	}
	state, err := p.load(&binding)
	if err != nil {
		return PublicRecord{}, err
	}
	var record *Record
	for _, existing := range state.Records {
		if existing.Name == name && existing.Device == device &&
			existing.ClientGeneration == generation {
			record = existing
			break
		}
	}
	if record == nil {
		return PublicRecord{}, provisionError(ErrNotEnrolled)
	}
	if record.Desired != "active" {
		return PublicRecord{}, provisionError(ErrRevoked)
	}
	if err := p.publish(state); err != nil {
		return PublicRecord{}, err
	}
	if err := p.confirm(state, []*Record{record}); err != nil {
		return PublicRecord{}, err
	}
	return p.public(state, record), nil
}

// ExportMaterial is the fresh sensitive read for one live device of the current
// Client. It never enrolls, rotates, reconciles, revives or modifies the
// ledger.
func (p *Provisioner) ExportMaterial(name, device, generation string) (ExportMaterial, error) {
	if err := requirePattern(nameRE, name); err != nil {
		return ExportMaterial{}, err
	}
	if err := requirePattern(nameRE, device); err != nil {
		return ExportMaterial{}, err
	}
	if err := requirePattern(hex64RE, generation); err != nil {
		return ExportMaterial{}, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	unlock, err := p.lock(filepath.Join(p.stateDir, "provision.lock"), 0o600, 0)
	if err != nil {
		return ExportMaterial{}, err
	}
	defer unlock()
	binding, err := p.readBinding()
	if err != nil {
		return ExportMaterial{}, err
	}
	state, err := p.load(&binding)
	if err != nil {
		return ExportMaterial{}, err
	}
	var record *Record
	for _, existing := range state.Records {
		if existing.Name == name && existing.Device == device &&
			existing.ClientGeneration == generation {
			record = existing
			break
		}
	}
	if record == nil {
		return ExportMaterial{}, provisionError(ErrNotEnrolled)
	}
	if record.Desired != "active" || record.Verified != "active" {
		return ExportMaterial{}, provisionError(ErrRevoked)
	}
	expected := RegistryRow{
		ProbeID:   record.ProbeID,
		Enabled:   true,
		SiteLabel: record.SiteLabel,
		PathLabel: record.PathLabel,
		KeyFile:   record.ProbeID + ".key",
	}
	registryRows, err := p.readRegistry()
	if err != nil {
		return ExportMaterial{}, err
	}
	found := false
	for _, row := range registryRows {
		if row.ProbeID == record.ProbeID {
			found = registryRowEqual(row, expected)
			break
		}
	}
	if !found {
		return ExportMaterial{}, provisionError(ErrRegistryChanged)
	}
	keyPath := filepath.Join(p.keyDir, expected.KeyFile)
	keyRaw, err := p.readFile(keyPath, 0o640, p.gid, 128)
	if err != nil || string(keyRaw) != record.Secret+"\n" {
		return ExportMaterial{}, provisionError(ErrKeyChanged)
	}
	if !p.proof(record, true) {
		return ExportMaterial{}, provisionError(ErrLiveUnconfirmed)
	}
	certificate, err := p.readFile(filepath.Join(p.configDir, "p6-server.pem"), 0o640, p.gid, 16384)
	if err != nil {
		return ExportMaterial{}, err
	}
	if certificatePin(certificate) != binding.CertificateSHA256 {
		return ExportMaterial{}, provisionError(ErrBinding)
	}
	return ExportMaterial{
		Binding:     binding,
		ProbeID:     record.ProbeID,
		Secret:      record.Secret,
		Certificate: string(certificate),
		SiteLabel:   record.SiteLabel,
		PathLabel:   record.PathLabel,
	}, nil
}

func sha256Hex(text string) (string, error) {
	digest := sha256.Sum256([]byte(text))
	return hex.EncodeToString(digest[:]), nil
}
