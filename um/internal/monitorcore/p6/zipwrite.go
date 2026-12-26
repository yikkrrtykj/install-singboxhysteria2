package p6

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"math"
	"unicode/utf8"
)

// The deterministic STORED-ZIP writer.
//
// The oracle's ZIPs are not "a ZIP some tool produced": the bytes are asserted.
// Both bundle.py and quality_distribution.py write through Python's zipfile with
// ZIP_STORED on a seekable stream, which pins:
//
//	create_system = 3 (unix), version made by = 788, version needed = 20;
//	flags = 0 for ASCII names and 0x800 for a UTF-8 name;
//	method = store, DOS time 0, DOS date 0x21 (1980-01-01);
//	no extra field, no comment, no Zip64;
//	external_attr supplied by the caller (0o100600 for the bundle,
//	0o600 for the quality package, all file type bits explicit where relevant).
//
// Go's archive/zip writer would set the data-descriptor flag and ignore the
// requested timestamp, so the bytes are written explicitly here instead.

const (
	zipDOSDate19800101 = 33 // ((1980-1980)<<9)|(1<<5)|1
	zipVersionNeeded   = 20
	zipVersionMadeBy   = 3<<8 | zipVersionNeeded // 788
	zipFlagUTF8        = 0x0800
)

type zipEntry struct {
	name         string
	data         []byte
	externalAttr uint32
}

func zipNameFlags(name string) uint16 {
	if isASCII(name) {
		return 0
	}
	return zipFlagUTF8
}

func isASCII(text string) bool {
	for i := 0; i < len(text); i++ {
		if text[i] >= 0x80 {
			return false
		}
	}
	return true
}

func zipLocalHeader(entry zipEntry) ([]byte, error) {
	return zipLocalHeaderWith(entry.name, crc32.ChecksumIEEE(entry.data), uint64(len(entry.data)))
}

func zipLocalHeaderWith(name string, crc uint32, size uint64) ([]byte, error) {
	if !utf8.ValidString(name) {
		return nil, errJSONType
	}
	if size > math.MaxUint32 {
		return nil, errTooLarge
	}
	header := make([]byte, 30, 30+len(name))
	binary.LittleEndian.PutUint32(header[0:], 0x04034b50)
	binary.LittleEndian.PutUint16(header[4:], zipVersionNeeded)
	binary.LittleEndian.PutUint16(header[6:], zipNameFlags(name))
	binary.LittleEndian.PutUint16(header[8:], 0) // method: store
	binary.LittleEndian.PutUint16(header[10:], 0)
	binary.LittleEndian.PutUint16(header[12:], zipDOSDate19800101)
	binary.LittleEndian.PutUint32(header[14:], crc)
	binary.LittleEndian.PutUint32(header[18:], uint32(size))
	binary.LittleEndian.PutUint32(header[22:], uint32(size))
	binary.LittleEndian.PutUint16(header[26:], uint16(len(name)))
	binary.LittleEndian.PutUint16(header[28:], 0)
	return append(header, name...), nil
}

func zipCentralHeader(entry zipEntry, offset uint64, size uint64) ([]byte, error) {
	return zipCentralHeaderWith(entry.name, crc32.ChecksumIEEE(entry.data), size, entry.externalAttr, offset)
}

func zipCentralHeaderWith(name string, crc uint32, size uint64, externalAttr uint32, offset uint64) ([]byte, error) {
	if !utf8.ValidString(name) {
		return nil, errJSONType
	}
	if size > math.MaxUint32 || offset > math.MaxUint32 {
		return nil, errTooLarge
	}
	header := make([]byte, 46, 46+len(name))
	binary.LittleEndian.PutUint32(header[0:], 0x02014b50)
	binary.LittleEndian.PutUint16(header[4:], zipVersionMadeBy)
	binary.LittleEndian.PutUint16(header[6:], zipVersionNeeded)
	binary.LittleEndian.PutUint16(header[8:], zipNameFlags(name))
	binary.LittleEndian.PutUint16(header[10:], 0) // method: store
	binary.LittleEndian.PutUint16(header[12:], 0)
	binary.LittleEndian.PutUint16(header[14:], zipDOSDate19800101)
	binary.LittleEndian.PutUint32(header[16:], crc)
	binary.LittleEndian.PutUint32(header[20:], uint32(size))
	binary.LittleEndian.PutUint32(header[24:], uint32(size))
	binary.LittleEndian.PutUint16(header[28:], uint16(len(name)))
	binary.LittleEndian.PutUint16(header[30:], 0) // extra length
	binary.LittleEndian.PutUint16(header[32:], 0) // comment length
	binary.LittleEndian.PutUint16(header[34:], 0) // disk number
	binary.LittleEndian.PutUint16(header[36:], 0) // internal attributes
	binary.LittleEndian.PutUint32(header[38:], externalAttr)
	binary.LittleEndian.PutUint32(header[42:], uint32(offset))
	return append(header, name...), nil
}

func zipEndRecord(entries int, centralSize, centralOffset uint64) ([]byte, error) {
	if entries > math.MaxUint16 || centralSize > math.MaxUint32 || centralOffset > math.MaxUint32 {
		return nil, errTooLarge
	}
	record := make([]byte, 22)
	binary.LittleEndian.PutUint32(record[0:], 0x06054b50)
	binary.LittleEndian.PutUint16(record[4:], 0)
	binary.LittleEndian.PutUint16(record[6:], 0)
	binary.LittleEndian.PutUint16(record[8:], uint16(entries))
	binary.LittleEndian.PutUint16(record[10:], uint16(entries))
	binary.LittleEndian.PutUint32(record[12:], uint32(centralSize))
	binary.LittleEndian.PutUint32(record[16:], uint32(centralOffset))
	binary.LittleEndian.PutUint16(record[20:], 0)
	return record, nil
}

// buildStoredZip writes the entries, in the order given, as one deterministic
// STORED archive.
func buildStoredZip(entries []zipEntry) ([]byte, error) {
	var buffer bytes.Buffer
	offsets := make([]uint64, len(entries))
	for index, entry := range entries {
		header, err := zipLocalHeader(entry)
		if err != nil {
			return nil, err
		}
		offsets[index] = uint64(buffer.Len())
		buffer.Write(header)
		buffer.Write(entry.data)
	}
	centralOffset := uint64(buffer.Len())
	for index, entry := range entries {
		header, err := zipCentralHeader(entry, offsets[index], uint64(len(entry.data)))
		if err != nil {
			return nil, err
		}
		buffer.Write(header)
	}
	centralSize := uint64(buffer.Len()) - centralOffset
	end, err := zipEndRecord(len(entries), centralSize, centralOffset)
	if err != nil {
		return nil, err
	}
	buffer.Write(end)
	return buffer.Bytes(), nil
}
