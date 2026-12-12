#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Prepare a build tree with a patched sing-box listener.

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

IGNORE = shutil.ignore_patterns(
    ".git", "__pycache__", "build", "*.so", "*.h", "*.pack",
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
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)

    with open(os.path.join(tree, "go.mod"), "a", encoding="utf-8") as fh:
        fh.write("\nreplace github.com/sagernet/sing-box => "
                 "./.overlay-sing-box\n")
    print(tree)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
