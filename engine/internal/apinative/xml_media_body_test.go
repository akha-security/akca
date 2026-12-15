package apinative

import (
	"encoding/json"
	"testing"
)

func TestOpenAPITextualXMLBodyPreservesNativeBytes(t *testing.T) {
	xml := `<?xml version="1.0"?><root attribute="quoted">a &amp; b</root>`
	for _, ct := range []string{"application/xml", "text/xml", "application/soap+xml; charset=utf-8"} {
		for _, source := range []string{"media_example", "schema_default", "schema_example"} {
			t.Run(ct+"/"+source, func(t *testing.T) {
				schema := map[string]interface{}{"type": "string"}
				media := map[string]interface{}{"schema": schema}
				switch source {
				case "media_example":
					media["example"] = xml
					schema["default"] = "not the selected example"
				case "schema_default":
					schema["default"] = xml
				case "schema_example":
					schema["example"] = xml
				}
				doc := map[string]interface{}{"openapi": "3.0.3", "paths": map[string]interface{}{"/xml": map[string]interface{}{"post": map[string]interface{}{"requestBody": map[string]interface{}{"content": map[string]interface{}{ct: media}}}}}}
				raw, err := json.Marshal(doc)
				if err != nil {
					t.Fatal(err)
				}
				inv, err := Import(raw, ImportOptions{BaseURL: "https://example.test"})
				if err != nil {
					t.Fatal(err)
				}
				if len(inv.Operations) != 1 {
					t.Fatal("XML operation lost")
				}
				op := inv.Operations[0]
				if op.ContentType != ct || op.Method != "POST" || op.BodyTemplate != xml {
					t.Fatalf("native XML request changed: method=%s type=%q body=%q", op.Method, op.ContentType, op.BodyTemplate)
				}
			})
		}
	}
}

func TestOpenAPIJSONStringBodyKeepsJSONEncoding(t *testing.T) {
	value := `<root>must remain a JSON string</root>`
	doc := map[string]interface{}{"openapi": "3.0.3", "paths": map[string]interface{}{"/json": map[string]interface{}{"post": map[string]interface{}{"requestBody": map[string]interface{}{"content": map[string]interface{}{"application/json": map[string]interface{}{"schema": map[string]interface{}{"type": "string", "default": value}}}}}}}}
	raw, _ := json.Marshal(doc)
	inv, err := Import(raw, ImportOptions{BaseURL: "https://example.test"})
	if err != nil {
		t.Fatal(err)
	}
	expected, _ := json.Marshal(value)
	if len(inv.Operations) != 1 || inv.Operations[0].BodyTemplate != string(expected) {
		t.Fatalf("JSON string encoding changed: %+v", inv.Operations)
	}
}
