#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Prepare a build tree with a patched sing-box listener.

Also carries the Driftline UDP game demultiplexer: the QUIC
service's PacketConn is wrapped so game-shaped datagrams
(magic "DLG1", see udp_game.go) are answered by the game
responder instead of dying in the QUIC stack. The wrap is
gated on the effective UDP_GAME/UDP_MASK settings, which the
engine publishes into the process environment before the
listener builds (off/salamander-on returns the raw socket).

The REALITY inbound is fed in-process through sing-box's
TCPInjectableInbound API (see core.go handleTCPConn), so its
listener must not bind a loopback port at all: a bound port is
exactly the unexplained non-HTTP loopback listener an inspector
finds first. sing-box has no "inject only, do not listen" option;
ListenPort=0 would bind an OS-chosen ephemeral port instead.

`go build -overlay` cannot replace files beneath GOMODCACHE, so
the patch carrier is a temporary tree: this script copies the
project and the pinned sing-box module into --tree-out, applies
two exact-string replacements to the listener copy, and adds a
replace directive. Nothing is vendored into the repo; the copy is
generated from the pinned version at build time, and every
replacement must match exactly once or preparation fails -- that
failure is the upstream-drift gate. When sing-box is upgraded and
these files change shape, the build stops here for a human to
reconcile instead of silently shipping an unpatched listener.

Usage: python3 tools/make_overlay.py --tree-out /tmp/tree
Prints the tree path on stdout (last line).
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys

PATCHES = {
    "common/listener/listener.go": [
        # Start(): a TCP listener with port 0 is inject-only; do not
        # bind, do not run the accept loop. UDP is untouched (the
        # HY2 inbound always carries a real port).
        (
            "\tif common.Contains(l.network, N.NetworkTCP) {\n"
            "\t\t_, err := l.ListenTCP()",
            "\tif common.Contains(l.network, N.NetworkTCP) &&\n"
            "\t\tl.listenOptions.ListenPort != 0 {\n"
            "\t\t_, err := l.ListenTCP()",
        ),
        # The system-proxy block dereferences tcpListener; it is only
        # reachable with setSystemProxy, which inject-only inbounds
        # never set, but keep the guard honest.
        (
            "\tif l.setSystemProxy {\n",
            "\tif l.setSystemProxy && l.tcpListener != nil {\n",
        ),
    ],
    "common/listener/listener_udp.go": [
        # ListenUDPWithConfig(): hand the QUIC service a wrapped
        # PacketConn that diverts Driftline game datagrams to
        # UDPGameHandler. The wrapper deliberately does not expose
        # SyscallConn/ReadMsgUDP, so quic-go takes its basicConn
        # ReadFrom path and cannot bypass the demultiplexer through
        # the raw fd (that costs batch/ECN optimizations; UDP_GAME=0
        # restores the raw socket exactly).
        (
            "\tl.logger.Info(\"udp server started at \", udpConn.LocalAddr())\n"
            "\treturn udpConn, err\n",
            "\tl.logger.Info(\"udp server started at \", udpConn.LocalAddr())\n"
            "\treturn wrapUDPGameConn(udpConn), err\n",
        ),
    ],
    "common/listener/listener_tcp.go": [
        (
            '\t"strings"\n\t"syscall"\n',
            '\t"strings"\n\t"sync"\n\t"syscall"\n',
        ),
        # ListenTCP(): direct callers (v2ray transports) with port 0
        # get a dummy listener that never accepts, so Serve blocks
        # harmlessly instead of binding an ephemeral port.
        (
            "func (l *Listener) ListenTCP() (net.Listener, error) {\n",
            "func (l *Listener) ListenTCP() (net.Listener, error) {\n"
            "\tif l.listenOptions.ListenPort == 0 {\n"
            "\t\tl.tcpListener = &injectOnlyListener{done: make(chan struct{})}\n"
            "\t\treturn l.tcpListener, nil\n"
            "\t}\n",
        ),
    ],
}

DUMMY = '''
// injectOnlyListener is the overlay's port-0 listener: it never
// accepts, so a transport Serve loop parked on it simply blocks
// until Close. Connections reach the inbound through the
// TCPInjectableInbound API instead of a bound socket.
type injectOnlyListener struct {
	done chan struct{}
	once sync.Once
}

func (d *injectOnlyListener) Accept() (net.Conn, error) {
	<-d.done
	return nil, net.ErrClosed
}

func (d *injectOnlyListener) Close() error {
	d.once.Do(func() { close(d.done) })
	return nil
}

func (d *injectOnlyListener) Addr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0}
}
'''


UDP_GAME = '''
// UDPGameHandler answers one Driftline game datagram (see the
// main package's udp_game.go for the wire format), or returns nil
// to stay silent. Set by the overlay glue file; nil disables the
// demultiplexer even when the socket is wrapped.
var UDPGameHandler func(pkt []byte, addr net.Addr) []byte

// udpGameGateOpen applies the gate at wrap time:
// UDP_GAME=0/false/no/off turns the responder off, and salamander
// obfuscation (UDP_MASK/HY2_OBFS=1/true/yes/on) forces it off --
// obfuscated packets are salt plus XOR noise, so a magic test on
// them is meaningless and diverting one would kill the node
// silently. The engine publishes the effective settings-layer
// values into the environment before building the listener
// (publishUDPGameGateEnv), so console saves decide this gate,
// not only panel variables.
func udpGameGateOpen() bool {
	// Canonical key only: publishUDPGameGateEnv mirrors the
	// effective gate (alias HY2_OBFS folded in by getEnv)
	// into UDP_MASK before the listener is built, and a
	// genuine panel UDP_MASK is itself authoritative. The
	// old dual-key scan let a stale panel HY2_OBFS=1 beside
	// UDP_MASK=0 close this gate while the handler (canonical
	// priority) stayed enabled -- no wrap, game replies
	// silently dead on the shared socket.
	switch strings.ToLower(strings.TrimSpace(os.Getenv("UDP_MASK"))) {
	case "1", "true", "yes", "on":
		return false
	}
	switch strings.ToLower(strings.TrimSpace(os.Getenv("UDP_GAME"))) {
	case "0", "false", "no", "off":
		return false
	}
	return true
}

// isUDPGameShape is the cheap pre-check: magic, version, a known
// type and length bounds. Full validation (zero padding, CRC32)
// happens in the handler; a packet that passes the shape test but
// fails validation is dropped, never handed to QUIC -- carrying
// the game magic already proves it was not a QUIC packet anyone
// meant to deliver (probability ~2^-40 for a random datagram).
func isUDPGameShape(pkt []byte) bool {
	if len(pkt) < 64 || len(pkt) > 512 {
		return false
	}
	if string(pkt[0:4]) != "DLG1" || pkt[4] != 1 {
		return false
	}
	switch pkt[5] {
	case 1, 2, 3:
		return true
	case 4:
		return len(pkt) >= 128
	}
	return false
}

// udpGameConn demultiplexes game datagrams out of the QUIC
// service's socket. It embeds net.PacketConn but intentionally
// does not forward SyscallConn/ReadMsgUDP/WriteMsgUDP: quic-go
// would otherwise read through the raw fd and bypass ReadFrom.
type udpGameConn struct {
	net.PacketConn
}

func wrapUDPGameConn(conn net.PacketConn) net.PacketConn {
	if !udpGameGateOpen() {
		return conn
	}
	return &udpGameConn{PacketConn: conn}
}

func (c *udpGameConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		n, addr, err := c.PacketConn.ReadFrom(p)
		if err != nil {
			return n, addr, err
		}
		if UDPGameHandler == nil || !isUDPGameShape(p[:n]) {
			return n, addr, nil
		}
		if reply := UDPGameHandler(p[:n], addr); len(reply) > 0 {
			// Best effort: a failed game reply must not disturb
			// the QUIC service sharing the socket.
			_, _ = c.PacketConn.WriteTo(reply, addr)
		}
	}
}
'''

UDP_GAME_GLUE = '''package main

// Overlay-only glue: register the Driftline UDP game responder
// with the patched sing-box listener. Generated by
// tools/make_overlay.py; not present in the repo build.

import "github.com/sagernet/sing-box/common/listener"

func init() {
	listener.UDPGameHandler = app.handleUDPGamePacket
}
'''

IGNORE = shutil.ignore_patterns(
    ".git", "__pycache__", "build", "*.so", "*.h", "*.pack", ".ci-tmp",
    "librt-*", "fetch-*")


def module_dir() -> str:
    # A fresh CI runner has an empty module cache: `go list -m` then
    # reports an empty Dir instead of downloading. Fetch first.
    subprocess.run(["go", "mod", "download", "github.com/sagernet/sing-box"],
                   check=True)
    out = subprocess.run(
        ["go", "list", "-m", "-f", "{{.Dir}}",
         "github.com/sagernet/sing-box"],
        capture_output=True, text=True, check=True)
    path = out.stdout.strip()
    if not path or not os.path.isdir(path):
        raise SystemExit("sing-box module dir not found after download: %r" % path)
    return path


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--tree-out", required=True,
                    help="directory to create the patched build tree in")
    args = ap.parse_args()

    project = os.getcwd()
    tree = os.path.abspath(args.tree_out)
    if os.path.exists(tree):
        shutil.rmtree(tree)
    shutil.copytree(project, tree, ignore=IGNORE)

    sing_box = os.path.join(tree, ".overlay-sing-box")
    shutil.copytree(module_dir(), sing_box)
    for root, dirs, files in os.walk(sing_box):
        os.chmod(root, 0o755)
        for name in files:
            os.chmod(os.path.join(root, name), 0o644)

    for rel, subs in PATCHES.items():
        path = os.path.join(sing_box, rel)
        with open(path, "r", encoding="utf-8") as fh:
            text = fh.read()
        for old, new in subs:
            if text.count(old) != 1:
                print("overlay patch drift: %s: pattern occurs %d times "
                      "(want 1); reconcile tools/make_overlay.py with "
                      "the pinned sing-box" % (rel, text.count(old)),
                      file=sys.stderr)
                return 1
            text = text.replace(old, new)
        if rel.endswith("listener_tcp.go"):
            text += DUMMY
        if rel.endswith("listener_udp.go"):
            text += UDP_GAME
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)

    # Glue between the main package's game responder and the
    # listener wrapper. It only exists in the overlay tree: the
    # repo build (no overlay) has no UDPGameHandler symbol to set,
    # and udp_game.go compiles standalone there.
    with open(os.path.join(tree, "udp_game_overlay.go"), "w",
              encoding="utf-8") as fh:
        fh.write(UDP_GAME_GLUE)

    with open(os.path.join(tree, "go.mod"), "a", encoding="utf-8") as fh:
        fh.write("\nreplace github.com/sagernet/sing-box => "
                 "./.overlay-sing-box\n")
    print(tree)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
