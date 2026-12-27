package runtime

import "github.com/tailscale/hujson"

// stripJSONC normalizes JSONC (comments and trailing commas) into strict JSON
// using github.com/tailscale/hujson instead of a hand-rolled lexer.
func stripJSONC(raw []byte) ([]byte, error) {
	return hujson.Standardize(raw)
}
