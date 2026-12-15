package main

// HLS playlist fetch + rewrite. Every URI in the playlist (bare
// lines and URI="..." attributes) is rewritten to a signed segment
// endpoint bound to that exact target URL, so the segment route can
// never be used as an open proxy. DRM playlists are declared
// unsupported on the item page path, never cracked or faked.

import (
	"bufio"
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

func (s *runtimeState) mediaHLS(bw *bufio.Writer, req *requestHead, keep bool, rest string) bool {
	// rest: <id>/index.m3u8  or  <id>/r
	parts := strings.SplitN(rest, "/", 2)
	if len(parts) != 2 {
		s.writeError(bw, req, 404, keep)
		return keep
	}
	id, tail := parts[0], parts[1]
	item := s.mediaFind(id)
	if item == nil {
		s.writeError(bw, req, 404, keep)
		return keep
	}
	exp, _ := strconv.ParseInt(queryValue(req.query, "exp"), 10, 64)
	if tail == "index.m3u8" && req.method == "GET" {
		if !s.mediaVerify("hls", id, queryValue(req.query, "sig"), exp) {
			s.writeError(bw, req, 404, keep)
			return keep
		}
		return s.mediaHLSPlaylist(bw, req, keep, item, item.URL, 0)
	}
	if tail == "r" && (req.method == "GET" || req.method == "HEAD") {
		raw, err := base64.RawURLEncoding.DecodeString(queryValue(req.query, "u"))
		if err != nil || len(raw) > 4096 {
			s.writeError(bw, req, 400, keep)
			return keep
		}
		target := string(raw)
		depth, _ := strconv.Atoi(queryValue(req.query, "d"))
		// Depth is signed (below): resetting d=0 by hand must not
		// reopen the nesting budget.
		if !s.mediaVerify("segd", id+"|"+target+"|"+strconv.Itoa(depth),
			queryValue(req.query, "sig"), exp) {
			s.writeError(bw, req, 404, keep)
			return keep
		}
		return s.mediaHLSSegment(bw, req, keep, item, target, depth)
	}
	s.writeError(bw, req, 404, keep)
	return keep
}

func (s *runtimeState) mediaHLSRewrite(playlist, base, id string, depth int) string {
	baseURL, _ := url.Parse(base)
	exp := time.Now().Add(6 * time.Hour).Unix()
	rewrite := func(uri string) string {
		abs, err := baseURL.Parse(strings.TrimSpace(uri))
		if err != nil {
			return uri
		}
		target := abs.String()
		sig := s.mediaSign("segd",
			id+"|"+target+"|"+strconv.Itoa(depth+1), exp)
		return "/media/hls/" + id + "/r?u=" +
			base64.RawURLEncoding.EncodeToString([]byte(target)) +
			"&sig=" + sig + "&exp=" + strconv.FormatInt(exp, 10) +
			"&d=" + strconv.Itoa(depth+1)
	}
	lines := strings.Split(playlist, "\n")
	for i, line := range lines {
		trim := strings.TrimSpace(line)
		if trim == "" {
			continue
		}
		if strings.HasPrefix(trim, "#") {
			// Rewrite URI="..." attributes (keys, maps, media).
			for {
				idx := strings.Index(line, `URI="`)
				if idx < 0 {
					break
				}
				rest := line[idx+5:]
				end := strings.Index(rest, `"`)
				if end < 0 {
					break
				}
				line = line[:idx+5] + rewrite(rest[:end]) + rest[end:]
				break
			}
			lines[i] = line
			continue
		}
		lines[i] = rewrite(trim)
	}
	return strings.Join(lines, "\n")
}

func (s *runtimeState) mediaHLSPlaylist(bw *bufio.Writer, req *requestHead,
	keep bool, item *mediaItem, target string, depth int) bool {
	if depth > 3 {
		s.writeError(bw, req, 502, keep)
		return keep
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	hdr := map[string]string{}
	if item.Referer != "" {
		hdr["Referer"] = item.Referer
	}
	resp, final, err := s.mediaFetch(ctx, target, "GET", hdr, false)
	if err != nil || resp.StatusCode >= 400 {
		if resp != nil {
			_ = resp.Body.Close()
		}
		s.writeError(bw, req, 502, keep)
		return keep
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
	if err != nil || len(raw) > 1<<20 || !strings.HasPrefix(strings.TrimSpace(string(raw)), "#EXTM3U") {
		s.writeError(bw, req, 502, keep)
		return keep
	}
	out := s.mediaHLSRewrite(string(raw), final, item.ID, depth)
	_ = writeResponse(bw, req, 200, "application/vnd.apple.mpegurl", []byte(out),
		[]headerPair{{"Cache-Control", "private, no-store"},
			{"Referrer-Policy", "no-referrer"}}, keep)
	return keep
}

func (s *runtimeState) mediaHLSSegment(bw *bufio.Writer, req *requestHead,
	keep bool, item *mediaItem, target string, depth int) bool {
	if !s.mediaAcquire() {
		_ = writeResponse(bw, req, 429, plainContent,
			[]byte("已有路在播，关掉一路再来"), []headerPair{{"Retry-After", "10"}}, keep)
		return keep
	}
	defer s.mediaRelease()
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	hdr := map[string]string{"Range": req.headers["range"]}
	if item.Referer != "" {
		hdr["Referer"] = item.Referer
	}
	resp, final, err := s.mediaFetch(ctx, target, req.method, hdr, false)
	if err != nil {
		s.writeError(bw, req, 502, keep)
		return keep
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	isPlaylist := strings.Contains(ct, "mpegurl") ||
		strings.HasSuffix(strings.ToLower(final), ".m3u8")
	if isPlaylist && req.method == "GET" {
		_ = resp.Body.Close()
		return s.mediaHLSPlaylist(bw, req, keep, item, target, depth)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 400 && !mediaContentAllowed(resp.Header.Get("Content-Type")) &&
		!strings.Contains(ct, "octet-stream") {
		// Key files are small binary; allow octet-stream above.
		s.writeError(bw, req, 502, keep)
		return keep
	}
	maxBytes := int64(64 << 20)
	if resp.ContentLength > 0 && resp.ContentLength <= 1<<20 {
		maxBytes = 1 << 20 // key-sized
	}
	in, out, complete := s.mediaStreamUpstream(bw, req, resp, maxBytes)
	s.mediaRecord(mediaStat{At: start.Unix(), Item: item.ID, Kind: "hls-seg",
		Entry: mediaEntryKind(s, req), In: in, Out: out,
		Ms: time.Since(start).Milliseconds(), Status: resp.StatusCode})
	return keep && req.keepAlive && complete
}

var _ = http.StatusOK
