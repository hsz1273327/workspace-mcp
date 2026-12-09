// Package preview provides optional, pluggable ephemeral preview links backed by a
// Redis/Valkey-compatible RESP2 store, signed with HMAC-SHA256 and served with strict
// same-origin XSS protections and native HTTP Range streaming.
package preview
