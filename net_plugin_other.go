//go:build !linux

package main

import "io"

func loadNetPluginStream(body io.Reader, want string) (netPlugin, string) {
	return nil, "load"
}
