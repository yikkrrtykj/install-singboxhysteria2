package p6

// chunkBytes is the oracle's streaming block size: p6_windows_bundle.CHUNK and
// quality_distribution's 65536. Every streamed response reads at most this much
// before writing, so one slow client cannot make the server hold a whole package
// in memory and the Windows package test can assert the bound.
const chunkBytes = 65536
