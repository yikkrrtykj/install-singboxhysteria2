//go:build linux || windows || darwin

package backup

// openPayload reverses writeTarGz: it decrypts (when a key is given), gunzips and
// reads the tar members. It is the restore-side primitive; it is deliberately
// strict so a damaged artifact can never yield a partial database silently.

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"fmt"
	"io"
	"os"
)

// openPayload returns the dump bytes and, when present, the ledger bytes.
func openPayload(path string, key []byte) (dump []byte, ledger []byte, err error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, fmt.Errorf("restore: read payload: %w", err)
	}
	if len(raw) == 0 {
		return nil, nil, errors.New("restore: payload is empty")
	}
	var plain []byte
	if len(key) > 0 {
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, nil, fmt.Errorf("restore: cipher: %w", err)
		}
		gcm, err := cipher.NewGCM(block)
		if err != nil {
			return nil, nil, fmt.Errorf("restore: gcm: %w", err)
		}
		if len(raw) < gcm.NonceSize() {
			return nil, nil, errors.New("restore: payload shorter than the nonce (truncated)")
		}
		nonce := raw[:gcm.NonceSize()]
		body := raw[gcm.NonceSize():]
		// Chunks are length-prefixed sealed blocks; the counter is mixed into the
		// nonce tail exactly as the writer did.
		var out bytes.Buffer
		var counter uint64
		for len(body) > 0 {
			if len(body) < 4 {
				return nil, nil, errors.New("restore: truncated chunk header")
			}
			size := int(body[0])<<24 | int(body[1])<<16 | int(body[2])<<8 | int(body[3])
			body = body[4:]
			if size <= 0 || size > len(body) {
				return nil, nil, errors.New("restore: truncated chunk body")
			}
			counter++
			chunkNonce := make([]byte, len(nonce))
			copy(chunkNonce, nonce)
			putUint64(chunkNonce[len(chunkNonce)-8:], counter)
			opened, err := gcm.Open(nil, chunkNonce, body[:size], nil)
			if err != nil {
				return nil, nil, fmt.Errorf("restore: decrypt chunk %d: %w (wrong key or damaged artifact)", counter, err)
			}
			out.Write(opened)
			body = body[size:]
		}
		plain = out.Bytes()
	} else {
		plain = raw
	}
	gz, err := gzip.NewReader(bytes.NewReader(plain))
	if err != nil {
		return nil, nil, fmt.Errorf("restore: gzip: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		header, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, nil, fmt.Errorf("restore: tar: %w", err)
		}
		switch header.Name {
		case "center.dump":
			buf, err := io.ReadAll(tr)
			if err != nil {
				return nil, nil, fmt.Errorf("restore: read dump: %w", err)
			}
			dump = buf
		case "ledger.jsonl":
			buf, err := io.ReadAll(tr)
			if err != nil {
				return nil, nil, fmt.Errorf("restore: read ledger: %w", err)
			}
			ledger = buf
		}
	}
	if len(dump) == 0 {
		return nil, nil, errors.New("restore: artifact contains no center.dump")
	}
	return dump, ledger, nil
}
