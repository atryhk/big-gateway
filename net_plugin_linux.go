//go:build linux

package main

/*
#cgo LDFLAGS: -ldl
#include <stdlib.h>
#include <string.h>
#include <dlfcn.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <fcntl.h>
#include <stdio.h>

typedef int (*cf_start_fn)(const char *);
typedef int (*cf_stop_fn)(void);
typedef char *(*cf_host_fn)(void);

static void *net_dlopen_memfd(const unsigned char *data, size_t len) {
	int fd = (int)syscall(SYS_memfd_create, "driftline-net.so", 1);
	if (fd < 0) return NULL;
	size_t off = 0;
	while (off < len) {
		ssize_t n = write(fd, data + off, len - off);
		if (n <= 0) { close(fd); return NULL; }
		off += (size_t)n;
	}
	char path[64];
	snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);
	void *h = dlopen(path, RTLD_NOW | RTLD_LOCAL);
	close(fd);
	return h;
}

static int net_cf_start(void *h, const char *url) {
	cf_start_fn fn = (cf_start_fn)dlsym(h, "cf_start");
	if (!fn) return -1;
	return fn(url);
}

static int net_cf_stop(void *h) {
	cf_stop_fn fn = (cf_stop_fn)dlsym(h, "cf_stop");
	if (!fn) return -1;
	return fn();
}

static int net_cf_host(void *h, char *buf, int cap) {
	cf_host_fn fn = (cf_host_fn)dlsym(h, "cf_host");
	if (!fn) return -1;
	char *v = fn();
	if (!v) return 0;
	size_t n = strlen(v);
	if (n >= (size_t)cap) n = (size_t)cap - 1;
	memcpy(buf, v, n);
	buf[n] = 0;
	free(v);
	return (int)n;
}
*/
import "C"

import "unsafe"

type dlNetPlugin struct{ handle unsafe.Pointer }

func loadNetPlugin(blob []byte) (netPlugin, string) {
	if len(blob) == 0 {
		return nil, "load"
	}
	h := C.net_dlopen_memfd((*C.uchar)(unsafe.Pointer(&blob[0])), C.size_t(len(blob)))
	if h == nil {
		return nil, "load"
	}
	return &dlNetPlugin{handle: h}, ""
}

func (p *dlNetPlugin) start(origin string) int {
	c := C.CString(origin)
	defer C.free(unsafe.Pointer(c))
	return int(C.net_cf_start(p.handle, c))
}

func (p *dlNetPlugin) stop() int { return int(C.net_cf_stop(p.handle)) }

func (p *dlNetPlugin) host() string {
	var buf [512]byte
	n := C.net_cf_host(p.handle, (*C.char)(unsafe.Pointer(&buf[0])), C.int(len(buf)))
	if n <= 0 {
		return ""
	}
	return string(buf[:n])
}
