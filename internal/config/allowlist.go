package config

import (
	"encoding/json"
	"fmt"

	"gopkg.in/yaml.v3"
)

// AllowlistMode represents the three-state presence semantics of an allowlist key.
// Zero value is AllowlistDenyAll (Fail-Closed).
type AllowlistMode uint8

const (
	AllowlistDenyAll      AllowlistMode = 0
	AllowlistUnrestricted AllowlistMode = 1
	AllowlistExplicit     AllowlistMode = 2
)

// StringAllowlist is the canonical zero-value Fail-Closed allowlist type shared
// between internal/config and internal/security.
//
// Wire format (JSON/YAML) is a standard []string:
//   - omitted key  -> AllowlistUnrestricted (serialized as omitted via IsZero/omitzero)
//   - explicit []  -> AllowlistDenyAll (serialized as [])
//   - non-empty [] -> AllowlistExplicit (serialized as ["a", ...])
type StringAllowlist struct {
	mode  AllowlistMode
	items []string
}

// UnrestrictedAllowlist constructs an allowlist representing an omitted key.
func UnrestrictedAllowlist() StringAllowlist {
	return StringAllowlist{mode: AllowlistUnrestricted}
}

// DenyAllAllowlist constructs an allowlist representing an explicit empty [] list.
func DenyAllAllowlist() StringAllowlist {
	return StringAllowlist{mode: AllowlistDenyAll}
}

// AllowlistFromSlice constructs a Fail-Closed allowlist from items.
// An empty or nil slice produces AllowlistDenyAll (never Unrestricted).
func AllowlistFromSlice(items []string) StringAllowlist {
	if len(items) == 0 {
		return DenyAllAllowlist()
	}
	cp := make([]string, len(items))
	copy(cp, items)
	return StringAllowlist{
		mode:  AllowlistExplicit,
		items: cp,
	}
}

// Mode returns the allowlist mode.
func (a StringAllowlist) Mode() AllowlistMode {
	return a.mode
}

// IsUnrestricted reports whether the key was omitted (unrestricted / role-default).
func (a StringAllowlist) IsUnrestricted() bool {
	return a.mode == AllowlistUnrestricted
}

// IsDenyAll reports whether the allowlist explicitly denies all entries.
func (a StringAllowlist) IsDenyAll() bool {
	return a.mode == AllowlistDenyAll
}

// IsExplicit reports whether the allowlist carries an explicit non-empty list.
func (a StringAllowlist) IsExplicit() bool {
	return a.mode == AllowlistExplicit
}

// Items returns a defensive copy of the explicit allowlist entries (nil if non-explicit).
func (a StringAllowlist) Items() []string {
	if a.mode != AllowlistExplicit || len(a.items) == 0 {
		return nil
	}
	cp := make([]string, len(a.items))
	copy(cp, a.items)
	return cp
}

// Clone returns a mutation-isolated copy of a.
func (a StringAllowlist) Clone() StringAllowlist {
	if a.mode != AllowlistExplicit {
		return StringAllowlist{mode: a.mode}
	}
	return AllowlistFromSlice(a.items)
}

// Validate rejects illegal internal mode/item combinations.
func (a StringAllowlist) Validate() error {
	switch a.mode {
	case AllowlistDenyAll:
		if len(a.items) != 0 {
			return fmt.Errorf("invalid StringAllowlist: DenyAll cannot carry %d items", len(a.items))
		}
		return nil
	case AllowlistUnrestricted:
		if len(a.items) != 0 {
			return fmt.Errorf("invalid StringAllowlist: Unrestricted cannot carry %d items", len(a.items))
		}
		return nil
	case AllowlistExplicit:
		if len(a.items) == 0 {
			return fmt.Errorf("invalid StringAllowlist: Explicit mode requires non-empty items")
		}
		return nil
	default:
		return fmt.Errorf("invalid StringAllowlist mode %d", a.mode)
	}
}

// IsZero implements Go 1.24+ json omitzero and yaml.IsZeroer so that
// AllowlistUnrestricted omits the key during serialization while AllowlistDenyAll
// explicitly marshals as [] for lossless round-trip encoding.
// Why: Preserving omitted vs [] distinction across Marshal/Unmarshal prevents
// Fail-Closed DenyAll lists from silently widening into Unrestricted on reload.
func (a StringAllowlist) IsZero() bool {
	return a.mode == AllowlistUnrestricted
}

// MarshalJSON encodes DenyAll as [], Explicit as ["..."], and Unrestricted as omitted (via omitzero).
func (a StringAllowlist) MarshalJSON() ([]byte, error) {
	if err := a.Validate(); err != nil {
		return nil, err
	}
	switch a.mode {
	case AllowlistExplicit:
		return json.Marshal(a.items)
	case AllowlistDenyAll:
		return []byte("[]"), nil
	default:
		//Why: Never emit null or [] for AllowlistUnrestricted (which would be lossy or decode back
		// as DenyAll); struct fields with json:",omitzero" omit the key via IsZero() before reaching here.
		return nil, fmt.Errorf("cannot marshal AllowlistUnrestricted standalone; omit the field via omitzero")
	}
}

// UnmarshalJSON decodes a JSON string array into DenyAll ([]) or Explicit ([...]).
// Explicit JSON null is rejected so omitted keys cannot be confused with null.
func (a *StringAllowlist) UnmarshalJSON(data []byte) error {
	trimmed := string(data)
	if trimmed == "null" {
		return fmt.Errorf("allowlist cannot be null; omit the key for unrestricted or use [] for deny-all")
	}
	var rawItems []*string
	if err := json.Unmarshal(data, &rawItems); err != nil {
		return err
	}
	items := make([]string, 0, len(rawItems))
	for i, elem := range rawItems {
		if elem == nil {
			return fmt.Errorf("allowlist entry [%d] cannot be null", i)
		}
		items = append(items, *elem)
	}
	*a = AllowlistFromSlice(items)
	return nil
}

// MarshalYAML encodes DenyAll as [] and Explicit as a string sequence.
// AllowlistUnrestricted must be omitted via yaml:",omitempty" (IsZero) and fails closed if marshaled directly.
func (a StringAllowlist) MarshalYAML() (any, error) {
	if err := a.Validate(); err != nil {
		return nil, err
	}
	switch a.mode {
	case AllowlistExplicit:
		return a.Items(), nil
	case AllowlistDenyAll:
		return []string{}, nil
	default:
		//Why: Never emit [] for AllowlistUnrestricted in YAML (which would round-trip back as DenyAll).
		return nil, fmt.Errorf("cannot marshal AllowlistUnrestricted in YAML; omit the field via omitempty")
	}
}

// UnmarshalYAML decodes a YAML string sequence into DenyAll or Explicit.
func (a *StringAllowlist) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind == yaml.ScalarNode && value.Tag == "!!null" {
		return fmt.Errorf("allowlist cannot be null; omit the key for unrestricted or use [] for deny-all")
	}
	var rawItems []*string
	if err := value.Decode(&rawItems); err != nil {
		return err
	}
	items := make([]string, 0, len(rawItems))
	for i, elem := range rawItems {
		if elem == nil {
			return fmt.Errorf("allowlist entry [%d] cannot be null", i)
		}
		items = append(items, *elem)
	}
	*a = AllowlistFromSlice(items)
	return nil
}
