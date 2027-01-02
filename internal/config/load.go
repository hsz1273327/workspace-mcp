package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// MaxConfigBytes is the hard size cap (2 MiB) enforced for both YAML and JSON config payloads.
const MaxConfigBytes = 2 * 1024 * 1024

type configLoadMeta struct {
	explicitMaxBGWaitTimeout     bool
	explicitDefaultBGWaitTimeout bool
}

// Load reads configuration from a YAML or JSON file (if path is non-empty),
// applies environment variable overrides, clamps omitted bg_wait defaults,
// runs Stage A validation, and seals an immutable RuntimePlan.
func Load(path string) (*RuntimePlan, error) {
	if strings.TrimSpace(path) == "" {
		return LoadBytes(nil, "yaml")
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("read config file %q: %w", path, err)
	}
	if info.Size() > MaxConfigBytes {
		return nil, fmt.Errorf("config file %q exceeds maximum size of %d bytes", path, MaxConfigBytes)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config file %q: %w", path, err)
	}
	format := "yaml"
	if strings.EqualFold(filepath.Ext(path), ".json") {
		format = "json"
	}
	plan, err := LoadBytes(raw, format)
	if err != nil {
		return nil, fmt.Errorf("parse config file %q: %w", path, err)
	}
	return plan, nil
}

// LoadBytes parses raw YAML or JSON configuration bytes, applies environment overrides,
// clamps omitted bg_wait defaults, runs Stage A validation, and seals a RuntimePlan.
func LoadBytes(raw []byte, format string) (*RuntimePlan, error) {
	if len(raw) > MaxConfigBytes {
		return nil, fmt.Errorf("config payload exceeds maximum size of %d bytes", MaxConfigBytes)
	}
	normFormat := strings.ToLower(strings.TrimSpace(format))
	switch normFormat {
	case "", "yaml", "yml", "json":
	default:
		return nil, fmt.Errorf("unsupported config format %q (expected yaml or json)", format)
	}

	cfg := Default()
	var meta configLoadMeta

	if len(bytes.TrimSpace(raw)) > 0 {
		var canonical []byte
		var err error
		switch normFormat {
		case "json":
			canonical, meta, err = strictJSONToCanonical(raw)
		case "", "yaml", "yml":
			canonical, meta, err = strictYAMLToCanonical(raw)
		}
		if err != nil {
			return nil, err
		}
		if err := decodeStrictJSON(canonical, cfg); err != nil {
			return nil, err
		}
	}

	if err := ApplyEnv(cfg, os.LookupEnv); err != nil {
		return nil, err
	}
	clampDerivedBGWaitDefaults(cfg, meta)
	return Resolve(cfg)
}

func decodeStrictJSON(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return errors.New("unexpected trailing data in config")
	}
	return nil
}

// isSchemaSubtreePath reports whether path points at one of the four JSON Schema
// subtrees exempted from ASCII-only key and non-null value restrictions:
// sideload.custom_api_tools[].endpoints[].{path_schema,query_schema,body_schema,response_schema}.
func isSchemaSubtreePath(path []string) bool {
	if len(path) < 6 {
		return false
	}
	if !strings.EqualFold(path[0], "sideload") ||
		!strings.EqualFold(path[1], "custom_api_tools") ||
		path[2] != "[]" ||
		!strings.EqualFold(path[3], "endpoints") ||
		path[4] != "[]" {
		return false
	}
	switch strings.ToLower(path[5]) {
	case "path_schema", "query_schema", "body_schema", "response_schema":
		return true
	default:
		return false
	}
}

func checkLegacyOrRemovedKey(path []string, key string) error {
	lower := strings.ToLower(key)
	if len(path) == 0 {
		switch lower {
		case "assets":
			return errors.New(`top-level "assets" has moved to "sideload.assets" in v0.6.0; migrate your config file (WORKSPACE_MCP_ASSETS_* environment variables remain supported)`)
		case "subagent":
			return errors.New(`top-level "subagent" has moved to "sideload.subagent" in v0.6.0; migrate your config file (WORKSPACE_MCP_SUBAGENT_* environment variables remain supported)`)
		}
		return nil
	}
	if len(path) == 1 && strings.EqualFold(path[0], "sideload") {
		switch lower {
		case "blender", "comfyui":
			return fmt.Errorf(`"sideload.%s" is not supported; configure Blender/ComfyUI as external Streamable HTTP MCP servers under "sideload.mcp_servers" (see docs/deployment-and-resources.md)`, lower)
		}
	}
	return nil
}

func validateStructuredKeyASCII(key string) error {
	for i := 0; i < len(key); i++ {
		c := key[i]
		if c < 0x20 || c >= 0x7f {
			return fmt.Errorf("config key %q must contain only printable ASCII characters", key)
		}
	}
	return nil
}

func strictYAMLToCanonical(raw []byte) ([]byte, configLoadMeta, error) {
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return []byte("{}"), configLoadMeta{}, nil
		}
		return nil, configLoadMeta{}, err
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, configLoadMeta{}, errors.New("multi-document YAML or trailing content is not supported")
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 {
		return []byte("{}"), configLoadMeta{}, nil
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return nil, configLoadMeta{}, errors.New("config root must be a YAML mapping")
	}
	var meta configLoadMeta
	var buf bytes.Buffer
	if err := emitYAMLNodeJSON(&buf, root, nil, false, &meta); err != nil {
		return nil, configLoadMeta{}, err
	}
	return buf.Bytes(), meta, nil
}

func emitYAMLNodeJSON(buf *bytes.Buffer, node *yaml.Node, path []string, inSchema bool, meta *configLoadMeta) error {
	if node == nil {
		return errors.New("unexpected nil YAML node")
	}
	if node.Anchor != "" {
		return fmt.Errorf("YAML anchor %q is not permitted in config", node.Anchor)
	}
	if node.Kind == yaml.AliasNode {
		return errors.New("YAML aliases are not permitted in config")
	}
	if !isAllowedYAMLTag(node.Tag) {
		return fmt.Errorf("YAML tag %q is not permitted in config", node.Tag)
	}

	switch node.Kind {
	case yaml.MappingNode:
		return emitYAMLMappingJSON(buf, node, path, inSchema, meta)
	case yaml.SequenceNode:
		return emitYAMLSequenceJSON(buf, node, path, inSchema, meta)
	case yaml.ScalarNode:
		return emitYAMLScalarJSON(buf, node, inSchema)
	default:
		return fmt.Errorf("unsupported YAML node kind %d", node.Kind)
	}
}

func isAllowedYAMLTag(tag string) bool {
	switch tag {
	case "", "!!map", "!!seq", "!!str", "!!int", "!!float", "!!bool", "!!null":
		return true
	default:
		return false
	}
}

func emitYAMLMappingJSON(buf *bytes.Buffer, node *yaml.Node, path []string, inSchema bool, meta *configLoadMeta) error {
	if len(node.Content)%2 != 0 {
		return errors.New("malformed YAML mapping")
	}
	seen := make(map[string]struct{}, len(node.Content)/2)
	seenLower := make(map[string]string, len(node.Content)/2)
	userMap := isUserKeyedMapPath(path)
	buf.WriteByte('{')
	for i := 0; i < len(node.Content); i += 2 {
		kNode := node.Content[i]
		vNode := node.Content[i+1]
		if kNode.Anchor != "" || kNode.Kind == yaml.AliasNode {
			return errors.New("YAML anchors and aliases are not permitted in mapping keys")
		}
		if kNode.Tag == "!!merge" || (kNode.Value == "<<" && kNode.Tag != "!!str") {
			return errors.New("YAML merge keys (<<) are not permitted in config")
		}
		if kNode.Kind != yaml.ScalarNode || kNode.Tag != "!!str" {
			return fmt.Errorf("non-string mapping key %q (tag %q) is not permitted", kNode.Value, kNode.Tag)
		}
		key := kNode.Value
		if err := checkLegacyOrRemovedKey(path, key); err != nil {
			return err
		}
		if !inSchema {
			if err := validateStructuredKeyASCII(key); err != nil {
				return err
			}
		}
		if _, dup := seen[key]; dup {
			return fmt.Errorf("duplicate key %q in config", key)
		}
		seen[key] = struct{}{}
		//Why: encoding/json matches struct tags case-insensitively; reject case-variant
		// duplicate struct keys (e.g. execution + Execution) outside user-keyed maps and JSON Schemas.
		if !inSchema && !userMap {
			lower := strings.ToLower(key)
			if prev, dup := seenLower[lower]; dup {
				return fmt.Errorf("duplicate key %q (conflicts with %q) in config", key, prev)
			}
			seenLower[lower] = key
		}

		childPath := append(path, key)
		recordConfigLoadMeta(childPath, meta)
		childInSchema := inSchema || isSchemaSubtreePath(childPath)

		if i > 0 {
			buf.WriteByte(',')
		}
		kb, err := json.Marshal(key)
		if err != nil {
			return err
		}
		buf.Write(kb)
		buf.WriteByte(':')
		if err := emitYAMLNodeJSON(buf, vNode, childPath, childInSchema, meta); err != nil {
			return err
		}
	}
	buf.WriteByte('}')
	return nil
}

func emitYAMLSequenceJSON(buf *bytes.Buffer, node *yaml.Node, path []string, inSchema bool, meta *configLoadMeta) error {
	buf.WriteByte('[')
	childPath := append(path, "[]")
	for i, elem := range node.Content {
		if i > 0 {
			buf.WriteByte(',')
		}
		if err := emitYAMLNodeJSON(buf, elem, childPath, inSchema, meta); err != nil {
			return err
		}
	}
	buf.WriteByte(']')
	return nil
}

func emitYAMLScalarJSON(buf *bytes.Buffer, node *yaml.Node, inSchema bool) error {
	switch node.Tag {
	case "!!null":
		if !inSchema {
			return errors.New("explicit null values are not permitted outside JSON Schema fields")
		}
		buf.WriteString("null")
		return nil
	case "!!bool":
		switch strings.ToLower(node.Value) {
		case "true":
			buf.WriteString("true")
		case "false":
			buf.WriteString("false")
		default:
			return fmt.Errorf("invalid boolean scalar %q", node.Value)
		}
		return nil
	case "!!int":
		//Why: Parse with big.Int rather than float64 so large 64-bit/arbitrary-precision
		// integers in JSON Schema subtrees preserve exact digits without precision loss.
		cleaned := strings.ReplaceAll(node.Value, "_", "")
		var bi big.Int
		if _, ok := bi.SetString(cleaned, 0); !ok {
			return fmt.Errorf("invalid integer scalar %q", node.Value)
		}
		buf.WriteString(bi.String())
		return nil
	case "!!float":
		cleaned := strings.ReplaceAll(node.Value, "_", "")
		low := strings.ToLower(cleaned)
		if strings.Contains(low, "inf") || strings.Contains(low, "nan") {
			return fmt.Errorf("non-finite float scalar %q is not permitted", node.Value)
		}
		f, err := strconv.ParseFloat(cleaned, 64)
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return fmt.Errorf("invalid float scalar %q", node.Value)
		}
		// Strip leading '+' which is valid YAML but invalid JSON, and ensure the emitted
		// token is valid JSON number syntax (handling YAML forms like 1., 1.e2, or hex floats).
		cleaned = strings.TrimPrefix(cleaned, "+")
		if strings.HasPrefix(cleaned, ".") {
			cleaned = "0" + cleaned
		} else if strings.HasPrefix(cleaned, "-.") {
			cleaned = "-0" + cleaned[1:]
		}
		if !json.Valid([]byte(cleaned)) {
			cleaned = strconv.FormatFloat(f, 'g', -1, 64)
		}
		buf.WriteString(cleaned)
		return nil
	case "!!str", "":
		sb, err := json.Marshal(node.Value)
		if err != nil {
			return err
		}
		buf.Write(sb)
		return nil
	default:
		return fmt.Errorf("unsupported scalar tag %q", node.Tag)
	}
}

func strictJSONToCanonical(raw []byte) ([]byte, configLoadMeta, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return nil, configLoadMeta{}, err
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return nil, configLoadMeta{}, errors.New("config root must be a JSON object")
	}
	var meta configLoadMeta
	var buf bytes.Buffer
	if err := emitJSONObject(&buf, dec, nil, false, &meta); err != nil {
		return nil, configLoadMeta{}, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, configLoadMeta{}, errors.New("unexpected trailing data in JSON config")
	}
	return buf.Bytes(), meta, nil
}

func emitJSONObject(buf *bytes.Buffer, dec *json.Decoder, path []string, inSchema bool, meta *configLoadMeta) error {
	buf.WriteByte('{')
	seen := make(map[string]struct{})
	seenLower := make(map[string]string)
	userMap := isUserKeyedMapPath(path)
	first := true
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		key, ok := tok.(string)
		if !ok {
			return fmt.Errorf("expected string key in JSON object, got %T", tok)
		}
		if err := checkLegacyOrRemovedKey(path, key); err != nil {
			return err
		}
		if !inSchema {
			if err := validateStructuredKeyASCII(key); err != nil {
				return err
			}
		}
		if _, dup := seen[key]; dup {
			return fmt.Errorf("duplicate key %q in JSON config", key)
		}
		seen[key] = struct{}{}
		if !inSchema && !userMap {
			lower := strings.ToLower(key)
			if prev, dup := seenLower[lower]; dup {
				return fmt.Errorf("duplicate key %q (conflicts with %q) in JSON config", key, prev)
			}
			seenLower[lower] = key
		}

		childPath := append(path, key)
		recordConfigLoadMeta(childPath, meta)
		childInSchema := inSchema || isSchemaSubtreePath(childPath)

		if !first {
			buf.WriteByte(',')
		}
		first = false
		kb, err := json.Marshal(key)
		if err != nil {
			return err
		}
		buf.Write(kb)
		buf.WriteByte(':')
		if err := emitJSONValue(buf, dec, childPath, childInSchema, meta); err != nil {
			return err
		}
	}
	endTok, err := dec.Token()
	if err != nil {
		return err
	}
	if d, ok := endTok.(json.Delim); !ok || d != '}' {
		return errors.New("expected '}' closing JSON object")
	}
	buf.WriteByte('}')
	return nil
}

func emitJSONValue(buf *bytes.Buffer, dec *json.Decoder, path []string, inSchema bool, meta *configLoadMeta) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	switch v := tok.(type) {
	case json.Delim:
		switch v {
		case '{':
			return emitJSONObject(buf, dec, path, inSchema, meta)
		case '[':
			buf.WriteByte('[')
			childPath := append(path, "[]")
			first := true
			for dec.More() {
				if !first {
					buf.WriteByte(',')
				}
				first = false
				if err := emitJSONValue(buf, dec, childPath, inSchema, meta); err != nil {
					return err
				}
			}
			endTok, err := dec.Token()
			if err != nil {
				return err
			}
			if d, ok := endTok.(json.Delim); !ok || d != ']' {
				return errors.New("expected ']' closing JSON array")
			}
			buf.WriteByte(']')
			return nil
		default:
			return fmt.Errorf("unexpected JSON delimiter %q", v)
		}
	case nil:
		if !inSchema {
			return errors.New("explicit null values are not permitted outside JSON Schema fields")
		}
		buf.WriteString("null")
		return nil
	case json.Number:
		buf.WriteString(v.String())
		return nil
	case bool:
		if v {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
		return nil
	case string:
		sb, err := json.Marshal(v)
		if err != nil {
			return err
		}
		buf.Write(sb)
		return nil
	default:
		return fmt.Errorf("unsupported JSON token %T", tok)
	}
}

func recordConfigLoadMeta(childPath []string, meta *configLoadMeta) {
	if len(childPath) == 2 && strings.EqualFold(childPath[0], "execution") {
		switch strings.ToLower(childPath[1]) {
		case "max_bg_wait_timeout":
			meta.explicitMaxBGWaitTimeout = true
		case "default_bg_wait_timeout":
			meta.explicitDefaultBGWaitTimeout = true
		}
	}
}

// isUserKeyedMapPath reports whether path points to a user-keyed map (whose keys are arbitrary
// client/host/role/tool/header names rather than Go struct field names).
func isUserKeyedMapPath(path []string) bool {
	if len(path) == 0 {
		return false
	}
	joined := strings.ToLower(strings.Join(path, "."))
	switch joined {
	case "auth.oauth.builtin.clients",
		"workspace.host_aliases",
		"runtime.project_overrides",
		"execution.control_cli.git_commit_policy.projects",
		"credentials.gitea",
		"credentials.git.hosts",
		"sideload.subagent.roles":
		return true
	}
	if len(path) == 6 &&
		strings.EqualFold(path[0], "sideload") &&
		strings.EqualFold(path[1], "custom_api_tools") &&
		strings.EqualFold(path[3], "endpoints") &&
		(strings.EqualFold(path[5], "headers") || strings.EqualFold(path[5], "headers_env")) {
		return true
	}
	return false
}
