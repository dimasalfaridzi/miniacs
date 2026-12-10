package security

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"io"
	"regexp"
	"sort"
	"strings"
	"sync"
)

// RedactedPlaceholder replaces sensitive values in logs, XML payloads, and UI caches.
const RedactedPlaceholder = "***REDACTED***"

var (
	secretsMu sync.RWMutex
	secrets   = make(map[string]struct{})
)

// RegisterSecret records a sensitive plaintext string so central redaction masks it
// anywhere it appears in logs or payloads. Empty or short (<3 byte) strings are ignored
// to avoid mangling common tokens.
func RegisterSecret(s string) {
	if len(s) < 3 {
		return
	}
	secretsMu.Lock()
	secrets[s] = struct{}{}
	secretsMu.Unlock()
}

// ClearSecrets removes all registered runtime secrets (primarily for tests).
func ClearSecrets() {
	secretsMu.Lock()
	secrets = make(map[string]struct{})
	secretsMu.Unlock()
}

var (
	authHeaderRe = regexp.MustCompile(`(?im)^(\s*Authorization\s*:\s*).*$`)
	kvSecretRe   = regexp.MustCompile(`(?i)\b(password|passwd|passphrase|presharedkey|psk|wepkey|secret|authorization|token)\s*([=:])\s*("[^"]*"|'[^']*'|[^\s,&;]+)`)
	xmlParamRe   = regexp.MustCompile(`(?is)(<ParameterValueStruct\b[^>]*>.*?<Name\b[^>]*>([^<]+)</Name>.*?<Value\b[^>]*>)([^<]*)(</Value>.*?</ParameterValueStruct>)`)
)

// IsSensitiveKey returns true if a parameter or config key name ends with a known
// sensitive credential suffix (case-insensitive).
func IsSensitiveKey(name string) bool {
	s := strings.ToLower(strings.TrimSpace(name))
	if s == "" {
		return false
	}
	suffixes := []string{
		"password",
		"passwd",
		"passphrase",
		"presharedkey",
		"psk",
		"wepkey",
		"secret",
		"authorization",
		"token",
	}
	for _, suf := range suffixes {
		if strings.HasSuffix(s, suf) {
			return true
		}
	}
	return false
}

// RedactString masks HTTP Authorization headers, key=value credential pairs, and
// any registered runtime secrets inside s.
func RedactString(s string) string {
	if s == "" {
		return s
	}
	out := authHeaderRe.ReplaceAllString(s, "${1}"+RedactedPlaceholder)
	out = kvSecretRe.ReplaceAllString(out, "${1}${2}"+RedactedPlaceholder)

	secretsMu.RLock()
	if len(secrets) > 0 {
		list := make([]string, 0, len(secrets))
		for sec := range secrets {
			list = append(list, sec)
		}
		secretsMu.RUnlock()
		// Replace longer secrets first to avoid partial masking.
		sort.Slice(list, func(i, j int) bool { return len(list[i]) > len(list[j]) })
		for _, sec := range list {
			out = strings.ReplaceAll(out, sec, RedactedPlaceholder)
		}
	} else {
		secretsMu.RUnlock()
	}
	return out
}

// RedactXML walks an XML token stream and replaces the <Value> text of any
// ParameterValueStruct whose <Name> is sensitive with RedactedPlaceholder.
// Registered secrets and Authorization patterns are also scrubbed.
// If XML parsing fails, a regex fallback is used.
func RedactXML(raw []byte) []byte {
	if len(bytes.TrimSpace(raw)) == 0 {
		return raw
	}
	redacted, ok := redactXMLStream(raw)
	if !ok {
		s := xmlParamRe.ReplaceAllStringFunc(string(raw), func(match string) string {
			sub := xmlParamRe.FindStringSubmatch(match)
			if len(sub) == 5 && IsSensitiveKey(sub[2]) {
				return sub[1] + RedactedPlaceholder + sub[4]
			}
			return match
		})
		return []byte(RedactString(s))
	}
	return []byte(RedactString(string(redacted)))
}

func redactXMLStream(raw []byte) ([]byte, bool) {
	dec := xml.NewDecoder(bytes.NewReader(raw))
	var buf bytes.Buffer
	enc := xml.NewEncoder(&buf)

	type ctxFrame struct {
		local string
	}
	var stack []ctxFrame
	inParamStruct := false
	inName := false
	inValue := false
	var currentName strings.Builder
	paramIsSensitive := false
	wroteValue := false

	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, false
		}
		switch t := tok.(type) {
		case xml.StartElement:
			local := t.Name.Local
			stack = append(stack, ctxFrame{local: local})
			if local == "ParameterValueStruct" {
				inParamStruct = true
				paramIsSensitive = false
				currentName.Reset()
			} else if inParamStruct && local == "Name" {
				inName = true
				currentName.Reset()
			} else if inParamStruct && local == "Value" {
				inValue = true
				wroteValue = false
			}
			if err := enc.EncodeToken(t); err != nil {
				return nil, false
			}
		case xml.EndElement:
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
			local := t.Name.Local
			if local == "Name" && inName {
				inName = false
				paramIsSensitive = IsSensitiveKey(currentName.String())
			} else if local == "Value" && inValue {
				if paramIsSensitive && !wroteValue {
					if err := enc.EncodeToken(xml.CharData(RedactedPlaceholder)); err != nil {
						return nil, false
					}
				}
				inValue = false
			} else if local == "ParameterValueStruct" {
				inParamStruct = false
				paramIsSensitive = false
			}
			if err := enc.EncodeToken(t); err != nil {
				return nil, false
			}
		case xml.CharData:
			if inName {
				currentName.Write(t)
				if err := enc.EncodeToken(t); err != nil {
					return nil, false
				}
			} else if inValue && paramIsSensitive {
				if !wroteValue {
					if err := enc.EncodeToken(xml.CharData(RedactedPlaceholder)); err != nil {
						return nil, false
					}
					wroteValue = true
				}
			} else {
				if err := enc.EncodeToken(t); err != nil {
					return nil, false
				}
			}
		default:
			if err := enc.EncodeToken(tok); err != nil {
				return nil, false
			}
		}
	}
	if err := enc.Flush(); err != nil {
		return nil, false
	}
	return buf.Bytes(), true
}

// PrettyXML formats an XML payload with indentation for human inspection.
// If raw is not valid XML, it returns string(raw) unchanged.
func PrettyXML(raw []byte) string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return ""
	}
	dec := xml.NewDecoder(bytes.NewReader(trimmed))
	var buf bytes.Buffer
	enc := xml.NewEncoder(&buf)
	enc.Indent("", "  ")
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return string(raw)
		}
		if err := enc.EncodeToken(tok); err != nil {
			return string(raw)
		}
	}
	if err := enc.Flush(); err != nil {
		return string(raw)
	}
	return buf.String()
}

// RedactJSON masks any JSON field values whose keys match IsSensitiveKey and runs
// RedactString across all string values, preserving JSON indentation where possible.
func RedactJSON(raw []byte) []byte {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return raw
	}
	var doc interface{}
	if err := json.Unmarshal(trimmed, &doc); err != nil {
		return []byte(RedactString(string(raw)))
	}
	scrubbed := redactJSONValue("", doc)
	out, err := json.MarshalIndent(scrubbed, "", "  ")
	if err != nil {
		return []byte(RedactString(string(raw)))
	}
	return out
}

func redactJSONValue(key string, v interface{}) interface{} {
	switch val := v.(type) {
	case map[string]interface{}:
		out := make(map[string]interface{}, len(val))
		for k, child := range val {
			out[k] = redactJSONValue(k, child)
		}
		return out
	case []interface{}:
		out := make([]interface{}, len(val))
		for i, child := range val {
			out[i] = redactJSONValue(key, child)
		}
		return out
	case string:
		if key != "" && IsSensitiveKey(key) {
			if val == "" {
				return ""
			}
			return RedactedPlaceholder
		}
		return RedactString(val)
	default:
		return val
	}
}
