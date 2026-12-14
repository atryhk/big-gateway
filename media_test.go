package main

import (
	"html"
	"net"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestMediaSSRFTable(t *testing.T) {
	blocked := []string{
		"http://127.0.0.1/x.mp4", "http://10.0.0.5/x", "http://192.168.1.1/x",
		"http://169.254.169.254/latest/meta-data", "http://100.64.0.1/x",
		"http://[::1]/x", "http://[fe80::1]/x", "http://[fd00::1]/x",
		"http://[::ffff:127.0.0.1]/x", "ftp://example.com/x",
		"https://user:pass@example.com/x", "https://example.com:22/x",
		"https://example.com:6379/x", "http://0.0.0.0/x", "http://224.0.0.1/x",
		"http://[2002:7f00:1::]/x", "http://[2001:0:7f00:1::]/x",
	}
	for _, raw := range blocked {
		u, _ := url.Parse(raw)
		if _, err := mediaValidateTarget(u, false); err == nil {
			t.Errorf("SSRF target allowed: %s", raw)
		}
	}
	u, _ := url.Parse("https://8.8.8.8/x.mp4")
	if _, err := mediaValidateTarget(u, false); err != nil {
		t.Errorf("public IP rejected: %v", err)
	}
	u, _ = url.Parse("https://8.8.8.8:8443/x.mp4")
	if _, err := mediaValidateTarget(u, true); err == nil {
		t.Error("public img allowed non-80/443 port")
	}
	for _, ip := range []string{"8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"} {
		if mediaIPBlocked(net.ParseIP(ip)) {
			t.Errorf("public %s blocked", ip)
		}
	}
}

func TestMediaDefaultOffAndSign(t *testing.T) {
	s := &runtimeState{runtimeDir: t.TempDir()}
	if s.mediaEnabled() {
		t.Fatal("media enabled by default")
	}
	resp := driftRespond(t, s, "GET", "/media", "192.0.2.40:1", nil, "")
	if !strings.Contains(resp, "404") {
		t.Fatalf("/media while off = %.80q, want 404", resp)
	}
	t.Setenv("MEDIA_ENABLE", "1")
	if !s.mediaEnabled() {
		t.Fatal("MEDIA_ENABLE=1 not honoured")
	}
	exp := time.Now().Add(time.Hour).Unix()
	sig := s.mediaSign("stream", "abc", exp)
	if !s.mediaVerify("stream", "abc", sig, exp) {
		t.Fatal("valid sig rejected")
	}
	if s.mediaVerify("hls", "abc", sig, exp) {
		t.Fatal("cross-scope sig accepted")
	}
	if s.mediaVerify("stream", "abd", sig, exp) {
		t.Fatal("tampered id accepted")
	}
	if s.mediaVerify("stream", "abc", sig, time.Now().Add(-time.Hour).Unix()) {
		t.Fatal("expired sig accepted")
	}
	resp = driftRespond(t, s, "GET", "/media", "192.0.2.40:1", nil, "")
	if !strings.Contains(resp, "Media library") {
		t.Fatalf("/media while on missing face: %.120q", resp)
	}
	// Console entry link must round-trip through the verifier:
	// same scope/id and a real /media/enter path.
	card := s.mediaDivisionCard()
	i := strings.Index(card, "/media/enter?sig=")
	if i < 0 {
		t.Fatalf("division card entry link broken: %.160q", card)
	}
	// Browsers unescape the hidden input value on copy.
	link := html.UnescapeString(card[i:])
	if j := strings.IndexAny(link, "\"< "); j >= 0 {
		link = link[:j]
	}
	u, err := url.Parse(link)
	if err != nil {
		t.Fatal(err)
	}
	exp2, _ := strconv.ParseInt(u.Query().Get("exp"), 10, 64)
	if !s.mediaVerify("entry", "desk", u.Query().Get("sig"), exp2) {
		t.Fatal("division card entry sig does not verify")
	}
	resp = driftRespond(t, s, "GET", "/media/desk", "192.0.2.40:1", nil, "")
	if !strings.Contains(resp, "404") {
		t.Fatal("desk without auth not 404")
	}
}

func TestMediaHLSRewrite(t *testing.T) {
	s := &runtimeState{runtimeDir: t.TempDir()}
	pl := "#EXTM3U\n#EXT-X-KEY:METHOD=AES-128,URI=\"key.bin\"\n" +
		"#EXT-X-STREAM-INF:BANDWIDTH=800000\nlow/index.m3u8\n" +
		"seg1.ts\nhttps://cdn.example.com/seg2.ts\n"
	out := s.mediaHLSRewrite(pl, "https://origin.example.com/v/master.m3u8", "item1", 0)
	for _, want := range []string{"/media/hls/item1/r?u=", "URI=\"/media/hls/item1/r?u="} {
		if !strings.Contains(out, want) {
			t.Fatalf("rewrite missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "\nseg1.ts") || strings.Contains(out, "cdn.example.com/seg2.ts\n") {
		t.Fatalf("bare URI leaked:\n%s", out)
	}
}

func TestMediaConcurrencyCap(t *testing.T) {
	s := &runtimeState{runtimeDir: t.TempDir()}
	if !s.mediaAcquire() || !s.mediaAcquire() {
		t.Fatal("first two streams refused")
	}
	if s.mediaAcquire() {
		t.Fatal("third stream allowed over cap 2")
	}
	s.mediaRelease()
	if !s.mediaAcquire() {
		t.Fatal("stream after release refused")
	}
	s.mediaRelease()
	s.mediaRelease()
}
