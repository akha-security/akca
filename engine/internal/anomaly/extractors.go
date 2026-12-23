package anomaly

import (
	"encoding/json"
	"fmt"
	"hash/crc32"
	"regexp"
	"sort"
	"strings"
)

var (
	reTitle   = regexp.MustCompile(`(?i)<title[^>]*>(.*?)</title>`)
	reDivID   = regexp.MustCompile(`(?i)<div[^>]*\sid=["']([^"']+)["']`)
	reClass   = regexp.MustCompile(`(?i)\sclass=["']([^"']+)["']`)
	reComment = regexp.MustCompile(`(?s)<!--(.*?)-->`)
	reInput   = regexp.MustCompile(`(?i)<input[^>]*\stype=["']([^"']+)["']`)
)

func checksumCRC32(s string) uint32 {
	return crc32.ChecksumIEEE([]byte(s))
}

// ExtractAttributes extracts structural fingerprint attributes from an HTTP response.
func ExtractAttributes(statusCode int, body string, headers map[string]string) AttributeSet {
	attrs := *NewAttributeSet()

	// 1. Status Code
	attrs.Set(STATUS_CODE, uint32(statusCode))

	// 2. Line count & Word count
	attrs.Set(LINE_COUNT, uint32(strings.Count(body, "\n")))
	attrs.Set(WORD_COUNT, uint32(strings.Count(body, " ")))
	attrs.Set(CONTENT_LENGTH, uint32(len(body)))

	// 3. Body content hashes
	attrs.Set(WHOLE_BODY_CONTENT, checksumCRC32(body))

	// Limited body content (first 1024 + last 1024 bytes)
	bodyBytes := []byte(body)
	bodyLen := len(bodyBytes)
	h := crc32.NewIEEE()
	if bodyLen < 2048 {
		h.Write(bodyBytes)
	} else {
		h.Write(bodyBytes[:1024])
		h.Write(bodyBytes[bodyLen-1024:])
	}
	attrs.Set(LIMITED_BODY_CONTENT, h.Sum32())

	// Initial body content (first 32 bytes)
	initLen := 32
	if bodyLen < initLen {
		initLen = bodyLen
	}
	attrs.Set(INITIAL_BODY_CONTENT, crc32.ChecksumIEEE(bodyBytes[:initLen]))

	// 4. Headers
	var diagHeaders []string
	for k, v := range headers {
		lowerK := strings.ToLower(k)
		if strings.HasPrefix(lowerK, "x-") || lowerK == "www-authenticate" ||
			strings.HasPrefix(lowerK, "access-control-") || lowerK == "cache-control" || lowerK == "via" {
			diagHeaders = append(diagHeaders, lowerK)
		}
		switch lowerK {
		case "content-type":
			split := strings.Split(v, ";")
			attrs.Set(CONTENT_TYPE, checksumCRC32(strings.TrimSpace(split[0])))
		case "content-location":
			attrs.Set(CONTENT_LOCATION, checksumCRC32(v))
		case "etag":
			attrs.Set(ETAG_HEADER, checksumCRC32(v))
		case "server":
			attrs.Set(SERVER_HEADER, checksumCRC32(v))
		case "location":
			attrs.Set(LOCATION, checksumCRC32(v))
		case "last-modified":
			attrs.Set(LAST_MODIFIED_HEADER, checksumCRC32(v))
		case "set-cookie":
			parts := strings.Split(v, ";")
			cName := strings.Split(parts[0], "=")[0]
			attrs.Set(SET_COOKIE_NAMES, checksumCRC32(strings.TrimSpace(cName)))
		}
	}
	if len(diagHeaders) > 0 {
		sort.Strings(diagHeaders)
		attrs.Set(OUTBOUND_EDGE_TAG_NAMES, checksumCRC32(strings.Join(diagHeaders, "|")))
	}

	// 5. HTML Elements
	if titleMatch := reTitle.FindStringSubmatch(body); len(titleMatch) > 1 {
		attrs.Set(PAGE_TITLE, checksumCRC32(strings.TrimSpace(titleMatch[1])))
	}

	divMatches := reDivID.FindAllStringSubmatch(body, 20)
	if len(divMatches) > 0 {
		var divIDs []string
		for _, m := range divMatches {
			if len(m) > 1 {
				divIDs = append(divIDs, m[1])
			}
		}
		sort.Strings(divIDs)
		attrs.Set(DIV_IDS, checksumCRC32(strings.Join(divIDs, "|")))
	}

	classMatches := reClass.FindAllStringSubmatch(body, 30)
	if len(classMatches) > 0 {
		var classes []string
		for _, m := range classMatches {
			if len(m) > 1 {
				classes = append(classes, m[1])
			}
		}
		sort.Strings(classes)
		attrs.Set(CSS_CLASSES, checksumCRC32(strings.Join(classes, "|")))
	}

	inputMatches := reInput.FindAllStringSubmatch(body, 20)
	if len(inputMatches) > 0 {
		var inputTypes []string
		for _, m := range inputMatches {
			if len(m) > 1 {
				inputTypes = append(inputTypes, strings.ToLower(m[1]))
			}
		}
		sort.Strings(inputTypes)
		attrs.Set(NON_HIDDEN_FORM_INPUT_TYPES, checksumCRC32(strings.Join(inputTypes, "|")))
	}

	commentMatches := reComment.FindAllStringSubmatch(body, 10)
	if len(commentMatches) > 0 {
		var comments []string
		for _, m := range commentMatches {
			if len(m) > 1 {
				comments = append(comments, m[1])
			}
		}
		sort.Strings(comments)
		attrs.Set(COMMENTS, checksumCRC32(strings.Join(comments, "|")))
	}

	// 6. JSON structural schema signature (key paths + key:valueType pairs)
	if trimmed := strings.TrimSpace(body); strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		var doc interface{}
		if json.Unmarshal([]byte(trimmed), &doc) == nil {
			var keys []string
			var schema []string
			collectJSONStructure(doc, "", 0, &keys, &schema)
			if len(keys) > 0 {
				sort.Strings(keys)
				attrs.Set(TAG_NAMES, checksumCRC32(strings.Join(keys, "|")))
			}
			if len(schema) > 0 {
				sort.Strings(schema)
				attrs.Set(HEADER_TAGS, checksumCRC32(strings.Join(schema, "|")))
			}
		}
	}

	return attrs
}

func collectJSONStructure(v interface{}, prefix string, depth int, keys, schema *[]string) {
	if depth > 1 || v == nil || len(*keys) >= 30 {
		return
	}
	switch val := v.(type) {
	case map[string]interface{}:
		for k, child := range val {
			if len(*keys) >= 30 {
				return
			}
			path := k
			if prefix != "" {
				path = prefix + "." + k
			}
			*keys = append(*keys, path)
			*schema = append(*schema, path+":"+jsonValueType(child))
			if depth == 0 {
				collectJSONStructure(child, path, depth+1, keys, schema)
			}
		}
	case []interface{}:
		if len(val) > 0 {
			collectJSONStructure(val[0], prefix, depth, keys, schema)
		}
	}
}

func jsonValueType(v interface{}) string {
	switch v.(type) {
	case nil:
		return "null"
	case bool:
		return "bool"
	case float64:
		return "number"
	case string:
		return "string"
	case []interface{}:
		return "array"
	case map[string]interface{}:
		return "object"
	default:
		return fmt.Sprintf("%T", v)
	}
}
