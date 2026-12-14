//go:build linux

package main

/*
#include <stdlib.h>

// read_env asks libc for one variable.
//
// getenv(3) walks the environ array the C library owns, which setenv() updates
// in place. That is the view a launcher's late write lands in -- not os.Getenv
// (the Go runtime copies the block at init) and not /proc/self/environ (the
// kernel fills that at exec and does not extend it afterwards).
//
// The result is copied into the caller's buffer because the pointer getenv
// returns is owned by libc and would dangle if anything later re-set the
// variable.
//
// Returns the length of the value, 0 when the variable is not set at all,
// -1 when it is set to the empty string, and -2 when the value does not fit
// in the buffer. The three cases are distinct: a scrub produces the empty
// one, and a caller must not treat it as "never had a value". The -2 case
// matters because a full buffer is ambiguous -- a value of exactly cap-1
// bytes also fills it -- and silently returning a truncated value would hand
// the caller a corrupted token or profile.
static int read_env(const char *name, char *buf, int cap) {
	const char *v = getenv(name);
	int n;

	if (cap > 0) {
		buf[0] = '\0';
	}
	if (v == NULL) {
		return 0;
	}
	if (v[0] == '\0') {
		return -1;
	}
	for (n = 0; v[n] != '\0' && n < cap - 1; n++) {
		buf[n] = v[n];
	}
	buf[n] = '\0';
	if (v[n] != '\0') {
		// The value runs past the buffer: report truncation instead of
		// returning the first cap-1 bytes as if they were the value.
		return -2;
	}
	return n;
}
*/
import "C"

import (
	"strings"
	"unsafe"
)

// envFromLibc returns key's value as libc currently sees it.
//
// An empty value is reported as absent: after a scrub the entry reads as a
// zero-length string, and returning it would shadow a real value that an
// earlier source still holds. Use envFromLibcPresent when the difference
// between "not set" and "set to empty" matters.
func envFromLibc(key string) (string, bool) {
	val, ok, present := envFromLibcPresent(key)
	if !present || !ok {
		return "", false
	}
	return val, true
}

// envFromLibcPresent reports whether the variable exists at all, and its value
// when the value is non-empty.
//
// The two are not the same thing: a launcher may set a variable to an empty
// string on purpose, and a scrub turns real values into empty ones. A caller
// that only wants "is there a usable value" asks envFromLibc. A value longer
// than the read buffer is also reported as present but unusable: the buffer
// would hold only a truncated prefix, and a truncated value is worse than
// none at all.
func envFromLibcPresent(key string) (string, bool, bool) {
	if key == "" {
		return "", false, false
	}
	ck := C.CString(key)
	defer C.free(unsafe.Pointer(ck))

	// RLock: read_env walks the libc environ array and copies the
	// value out; a concurrent setenv/unsetenv reallocs/frees that
	// array and its strings (R102). Writers take libcEnvMu.Lock
	// via envSet/envUnset (env_lock.go).
	libcEnvMu.RLock()
	var buf [8192]C.char
	n := C.read_env(ck, &buf[0], C.int(len(buf)))
	libcEnvMu.RUnlock()
	// n < 0 is the "defined, empty" case the helper reports separately.
	if n == -1 {
		return "", false, true
	}
	// n == -2 is the "defined, but longer than the buffer" case: the value
	// exists, but what is in buf is a truncated prefix, not the value, so
	// it is reported as unusable rather than returned.
	if n == -2 {
		return "", false, true
	}
	if n <= 0 {
		return "", false, false
	}
	val := strings.TrimSpace(C.GoString(&buf[0]))
	if val == "" || strings.IndexByte(val, 0) >= 0 {
		return "", false, true
	}
	return val, true, true
}

// envFromLibcTooLong reports whether key's libc value exists but is longer
// than the read buffer (the -2 case in read_env).
//
// envFromLibcPresent reports that case the same way as present-but-empty
// (both are ("", false, true) -- the L15 contract: an over-long value is
// present but unusable, never truncated), and snapshotEnv must tell them
// apart: an empty entry means "scrubbed or deliberately blank", so the
// remembered value is dropped; an over-long entry means the live value
// simply does not fit the buffer, so the remembered value stays (G2).
// The buffer size here must match envFromLibcPresent's, or the two would
// disagree about what "too long" means.
func envFromLibcTooLong(key string) bool {
	if key == "" {
		return false
	}
	ck := C.CString(key)
	defer C.free(unsafe.Pointer(ck))

	libcEnvMu.RLock()
	defer libcEnvMu.RUnlock()
	var buf [8192]C.char
	return C.read_env(ck, &buf[0], C.int(len(buf))) == -2
}

// setenvLibcOnly writes key=value through libc setenv(3) alone, without
// touching the Go runtime's copy of the environment -- the exact shape of
// a launcher's late write after dlopen. os.Setenv updates both views, so
// it cannot stage a value that exists only in libc.
//
// Test support only: a _test.go file cannot import "C" on this toolchain
// ("use of cgo in test ... not supported", reproduced in a minimal package
// and already noted in new1_test.go), so the call has to live in a
// non-test file. No production code calls it; a test that uses it must
// leave the two views in agreement again (t.Setenv's cleanup unsets the
// key from both), or later tests that read the same key through the
// snapshot will see a stale libc value shadowing them.
func setenvLibcOnly(key, value string) {
	if key == "" {
		return
	}
	ck := C.CString(key)
	defer C.free(unsafe.Pointer(ck))
	cv := C.CString(value)
	defer C.free(unsafe.Pointer(cv))
	libcEnvMu.Lock()
	C.setenv(ck, cv, 1)
	libcEnvMu.Unlock()
}
