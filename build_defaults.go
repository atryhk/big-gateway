package main

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
)

var buildDefaults = map[string]string{}

func loadBuildDefaults(encoded string) {
	encoded = strings.TrimSpace(encoded)
	if encoded == "" {
		return
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return
	}
	var values map[string]string
	if err := json.Unmarshal(raw, &values); err != nil {
		return
	}
	for key, value := range values {
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		if key != "" && value != "" {
			buildDefaults[key] = value
		}
	}
}

func buildEnv(key, def string) string {
	if value := strings.TrimSpace(os.Getenv(key)); value != "" {
		return value
	}
	if value := strings.TrimSpace(buildDefaults[key]); value != "" {
		return value
	}
	return def
}
