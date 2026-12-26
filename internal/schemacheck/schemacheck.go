// Package schemacheck is a small, dependency-free JSON Schema validator for
// the published schema under schemas/. It implements the subset of JSON Schema
// draft 2020-12 used there: type, required, properties, items, enum, const,
// pattern, minLength, minimum, maximum, additionalProperties, allOf, anyOf,
// oneOf, $defs and local $ref. Other keywords are ignored.
package schemacheck

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Draft2020_12 is the only schema dialect accepted by ValidateBytes.
const Draft2020_12 = "https://json-schema.org/draft/2020-12/schema"

// ValidateFile loads schemaPath and docPath and validates docPath against the schema.
func ValidateFile(schemaPath, docPath string) error {
	schemaBytes, err := os.ReadFile(schemaPath)
	if err != nil {
		return fmt.Errorf("read schema: %w", err)
	}
	docBytes, err := os.ReadFile(docPath)
	if err != nil {
		return fmt.Errorf("read document: %w", err)
	}
	return ValidateBytes(schemaBytes, docBytes)
}

// ValidateBytes validates a JSON document against a JSON Schema document.
func ValidateBytes(schemaBytes, docBytes []byte) error {
	schema, err := decodeJSON(schemaBytes)
	if err != nil {
		return fmt.Errorf("parse schema: %w", err)
	}
	root, ok := schema.(map[string]any)
	if !ok {
		return fmt.Errorf("parse schema: top-level value must be an object")
	}
	if dialect, ok := root["$schema"].(string); ok && dialect != Draft2020_12 {
		return fmt.Errorf("unsupported schema dialect %q (want %q)", dialect, Draft2020_12)
	}
	doc, err := decodeJSON(docBytes)
	if err != nil {
		return fmt.Errorf("parse document: %w", err)
	}
	v := &validator{root: root}
	return v.validate(root, doc, "$")
}

func decodeJSON(data []byte) (any, error) {
	var out any
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, err
	}
	return out, nil
}

type validator struct {
	root map[string]any
}

func (v *validator) validate(schema map[string]any, value any, path string) error {
	if ref, ok := schema["$ref"].(string); ok {
		target, err := v.resolveRef(ref)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		if err := v.validate(target, value, path); err != nil {
			return err
		}
	}

	if rawType, ok := schema["type"]; ok {
		if err := checkType(rawType, value, path); err != nil {
			return err
		}
	}

	if want, ok := schema["const"]; ok && !reflect.DeepEqual(value, want) {
		return fmt.Errorf("%s: value %v does not equal const %v", path, value, want)
	}
	if rawEnum, ok := schema["enum"].([]any); ok {
		matched := false
		for _, candidate := range rawEnum {
			if reflect.DeepEqual(value, candidate) {
				matched = true
				break
			}
		}
		if !matched {
			return fmt.Errorf("%s: value %v is not one of the allowed enum values", path, value)
		}
	}

	switch typed := value.(type) {
	case string:
		if err := validateString(schema, typed, path); err != nil {
			return err
		}
	case float64:
		if err := validateNumber(schema, typed, path); err != nil {
			return err
		}
	case []any:
		if rawItems, ok := schema["items"].(map[string]any); ok {
			for i, item := range typed {
				if err := v.validate(rawItems, item, fmt.Sprintf("%s[%d]", path, i)); err != nil {
					return err
				}
			}
		}
	case map[string]any:
		if err := v.validateObject(schema, typed, path); err != nil {
			return err
		}
	}

	if all, ok := schema["allOf"].([]any); ok {
		for _, raw := range all {
			sub, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			if err := v.validate(sub, value, path); err != nil {
				return err
			}
		}
	}
	if anyOf, ok := schema["anyOf"].([]any); ok {
		matched := false
		for _, raw := range anyOf {
			sub, ok := raw.(map[string]any)
			if ok && v.validate(sub, value, path) == nil {
				matched = true
				break
			}
		}
		if !matched {
			return fmt.Errorf("%s: value does not match any schema in anyOf", path)
		}
	}
	if one, ok := schema["oneOf"].([]any); ok {
		count := 0
		for _, raw := range one {
			sub, ok := raw.(map[string]any)
			if ok && v.validate(sub, value, path) == nil {
				count++
			}
		}
		if count != 1 {
			return fmt.Errorf("%s: value matched %d schemas in oneOf (want exactly 1)", path, count)
		}
	}
	return nil
}

func (v *validator) validateObject(schema map[string]any, obj map[string]any, path string) error {
	if required, ok := schema["required"].([]any); ok {
		for _, raw := range required {
			key, ok := raw.(string)
			if !ok {
				continue
			}
			if _, present := obj[key]; !present {
				return fmt.Errorf("%s: missing required property %q", path, key)
			}
		}
	}
	props, _ := schema["properties"].(map[string]any)
	for _, key := range sortedKeys(obj) {
		childPath := path + "." + key
		if rawSub, ok := props[key]; ok {
			if sub, ok := rawSub.(map[string]any); ok {
				if err := v.validate(sub, obj[key], childPath); err != nil {
					return err
				}
			}
			continue
		}
		switch extra := schema["additionalProperties"].(type) {
		case bool:
			if !extra {
				return fmt.Errorf("%s: unknown property %q is not allowed", path, key)
			}
		case map[string]any:
			if err := v.validate(extra, obj[key], childPath); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateString(schema map[string]any, value, path string) error {
	if raw, ok := schema["minLength"]; ok {
		if min, ok := raw.(float64); ok && float64(len([]rune(value))) < min {
			return fmt.Errorf("%s: string length %d is less than minLength %v", path, len([]rune(value)), min)
		}
	}
	if pattern, ok := schema["pattern"].(string); ok {
		re, err := regexp.Compile(pattern)
		if err != nil {
			return fmt.Errorf("%s: invalid schema pattern %q: %w", path, pattern, err)
		}
		if !re.MatchString(value) {
			return fmt.Errorf("%s: string %q does not match pattern %q", path, value, pattern)
		}
	}
	return nil
}

func validateNumber(schema map[string]any, value float64, path string) error {
	if min, ok := schema["minimum"].(float64); ok && value < min {
		return fmt.Errorf("%s: number %v is less than minimum %v", path, value, min)
	}
	if max, ok := schema["maximum"].(float64); ok && value > max {
		return fmt.Errorf("%s: number %v is greater than maximum %v", path, value, max)
	}
	return nil
}

func checkType(rawType any, value any, path string) error {
	var wanted []string
	switch typed := rawType.(type) {
	case string:
		wanted = []string{typed}
	case []any:
		for _, raw := range typed {
			if name, ok := raw.(string); ok {
				wanted = append(wanted, name)
			}
		}
	default:
		return nil
	}
	for _, name := range wanted {
		if typeMatches(name, value) {
			return nil
		}
	}
	return fmt.Errorf("%s: value %v has type %s, want %s", path, value, typeName(value), strings.Join(wanted, " or "))
}

func typeMatches(name string, value any) bool {
	switch name {
	case "object":
		_, ok := value.(map[string]any)
		return ok
	case "array":
		_, ok := value.([]any)
		return ok
	case "string":
		_, ok := value.(string)
		return ok
	case "boolean":
		_, ok := value.(bool)
		return ok
	case "null":
		return value == nil
	case "number":
		_, ok := value.(float64)
		return ok
	case "integer":
		n, ok := value.(float64)
		return ok && math.Trunc(n) == n
	default:
		return true
	}
}

func typeName(value any) string {
	switch value.(type) {
	case nil:
		return "null"
	case map[string]any:
		return "object"
	case []any:
		return "array"
	case string:
		return "string"
	case bool:
		return "boolean"
	case float64:
		return "number"
	default:
		return fmt.Sprintf("%T", value)
	}
}

// resolveRef resolves a local JSON pointer reference such as "#/$defs/node".
func (v *validator) resolveRef(ref string) (map[string]any, error) {
	if !strings.HasPrefix(ref, "#") {
		return nil, fmt.Errorf("unsupported non-local $ref %q", ref)
	}
	pointer := strings.TrimPrefix(ref, "#")
	if pointer == "" {
		return v.root, nil
	}
	if !strings.HasPrefix(pointer, "/") {
		return nil, fmt.Errorf("unsupported $ref %q", ref)
	}
	var current any = v.root
	for _, rawToken := range strings.Split(strings.TrimPrefix(pointer, "/"), "/") {
		token := strings.ReplaceAll(strings.ReplaceAll(rawToken, "~1", "/"), "~0", "~")
		switch node := current.(type) {
		case map[string]any:
			next, ok := node[token]
			if !ok {
				return nil, fmt.Errorf("unresolved $ref %q", ref)
			}
			current = next
		case []any:
			idx, err := strconv.Atoi(token)
			if err != nil || idx < 0 || idx >= len(node) {
				return nil, fmt.Errorf("unresolved $ref %q", ref)
			}
			current = node[idx]
		default:
			return nil, fmt.Errorf("unresolved $ref %q", ref)
		}
	}
	target, ok := current.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("$ref %q does not point to a schema object", ref)
	}
	return target, nil
}

func sortedKeys(obj map[string]any) []string {
	keys := make([]string, 0, len(obj))
	for key := range obj {
		keys = append(keys, key)
	}
	sort.Strings(keys) // deterministic error reporting
	return keys
}
