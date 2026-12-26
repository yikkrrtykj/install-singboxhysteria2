package store

// Shared helpers: hashing, byte equality and tiny conversions.

import (
	"bytes"
	"crypto/sha256"
	"strconv"
)

func sha256Sum(body []byte) []byte {
	sum := sha256.Sum256(body)
	return sum[:]
}

func bytesEqual(left, right []byte) bool { return bytes.Equal(left, right) }

func itoa(value int64) string { return strconv.FormatInt(value, 10) }
