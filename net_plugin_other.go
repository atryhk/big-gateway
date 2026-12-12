//go:build !linux

package main

func loadNetPlugin(blob []byte) (netPlugin, string) {
	return nil, "load"
}
