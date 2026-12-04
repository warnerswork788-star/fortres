// Package fortress puts Fortress in front of any net/http handler (Gin, Echo, chi, plain http.ServeMux...).
// Standard library only: copy this file, or: go get github.com/warnerswork788-star/fortres/integrations/go@main
//
//	guard, err := fortress.New(fortress.Options{URL: "http://127.0.0.1:8000"})
//	if err != nil { log.Fatal(err) }
//	http.ListenAndServe(":3000", guard(yourHandler))   // OUTERMOST: before routers, body readers, static files
//
// Run Fortress next to your app with FORWARD_AUTH=nginx TRUSTED_PROXIES=127.0.0.1 (it never needs a public port).
// Every request is described to Fortress (/.fortress/auth) before your handler sees it, like nginx's auth_request:
//
//	allowed       -> your handler, with X-Fortress-Verified / -Crawler / -Auth set by Fortress (never the client's
//	                 copies) and X-Forwarded-For / X-Real-IP set to the real client; bodies capped at MaxBody
//	no session    -> the "Checking your browser" page        refused -> 403 / 429 / ...
//	Fortress down -> 503 (fail closed)
//
// /.fortress/* is passed to Fortress; /.fortress/auth is never reachable from outside. WebSocket handshakes are
// ordinary requests here, so they are judged too.
package fortress

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Options configures the guard. Only URL is required.
type Options struct {
	URL            string        // where Fortress listens, e.g. http://127.0.0.1:8000
	TrustedProxies []string      // CIDRs of your own load balancer/CDN in front of this app (X-Forwarded-For)
	MaxBody        int64         // largest request body in bytes (default 10 MiB)
	Timeout        time.Duration // how long to wait for Fortress (default 5 s)
	Client         *http.Client  // optional; default: a pooled client with Timeout
}

const (
	sec            = "/.fortress/"
	auth           = "/.fortress/auth"
	secBodyMax     = 64 << 10
	respMax        = 2 << 20
	respMaxHeaders = 100 // a Fortress answer has a handful; more is a broken answer
)

var (
	describeDrop = set("x-original-uri", "x-original-url", "x-original-method", "x-forwarded-uri",
		"x-forwarded-method", "x-forwarded-host", "x-forwarded-for", "x-forwarded-proto", "x-forwarded-port",
		"x-forwarded-prefix", "x-real-ip", "forwarded", "host",
		// hop-by-hop and framing: Fortress gets a description, never the body
		"connection", "keep-alive", "proxy-connection", "te", "trailer", "transfer-encoding", "content-length",
		"expect", "http2-settings", "proxy-authorization", "upgrade")
	toAppDrop = []string{"X-Fortress-Verified", "X-Fortress-Crawler", "X-Fortress-Auth", "X-Original-Url",
		"X-Original-Uri", "X-Original-Method", "X-Rewrite-Url", "X-Http-Method-Override", "X-Http-Method",
		"X-Method-Override", "Forwarded", "True-Client-Ip", "X-Client-Ip", "X-Forwarded-For", "X-Real-Ip"}
	fromFortress = []string{"X-Fortress-Verified", "X-Fortress-Crawler", "X-Fortress-Auth"}
	respDrop     = set("connection", "keep-alive", "transfer-encoding", "content-length", "trailer", "upgrade")
	digits       = regexp.MustCompile(`^[0-9]+$`)
)

func set(names ...string) map[string]bool {
	m := make(map[string]bool, len(names))
	for _, n := range names {
		m[n] = true
	}
	return m
}

type guard struct {
	base    *url.URL
	client  *http.Client
	trusted []netip.Prefix
	maxBody int64
}

// New returns middleware that sends every request past Fortress first.
func New(o Options) (func(http.Handler) http.Handler, error) {
	if o.URL == "" {
		o.URL = "http://127.0.0.1:8000"
	}
	u, err := url.Parse(o.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return nil, errors.New("fortress: URL must be http(s)://host:port")
	}
	g := &guard{base: u, maxBody: o.MaxBody, client: o.Client}
	if g.maxBody <= 0 {
		g.maxBody = 10 << 20
	}
	if o.Timeout <= 0 {
		o.Timeout = 5 * time.Second
	}
	if g.client == nil {
		g.client = &http.Client{
			Timeout: o.Timeout,
			Transport: &http.Transport{MaxIdleConnsPerHost: 256, IdleConnTimeout: 60 * time.Second,
				DisableCompression: true, Proxy: nil, MaxResponseHeaderBytes: 64 << 10},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	for _, c := range o.TrustedProxies {
		c = strings.TrimSpace(c)
		if !strings.Contains(c, "/") {
			a, err := netip.ParseAddr(c)
			if err != nil {
				return nil, fmt.Errorf("fortress: bad TrustedProxies entry %q", c)
			}
			c = netip.PrefixFrom(a, a.BitLen()).String()
		}
		p, err := netip.ParsePrefix(c)
		if err != nil {
			return nil, fmt.Errorf("fortress: bad TrustedProxies entry %q", c)
		}
		g.trusted = append(g.trusted, p.Masked())
	}
	return g.wrap, nil
}

func plainAddr(s string) (netip.Addr, bool) {
	s = strings.Trim(strings.TrimSpace(s), "[]")
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}

func (g *guard) isTrusted(a netip.Addr) bool {
	for _, p := range g.trusted {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// ClientIP is the visitor's address: the peer, or the right-most X-Forwarded-For hop your trusted proxies didn't add.
func (g *guard) clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer, ok := plainAddr(host)
	if !ok {
		return "127.0.0.1"
	}
	if !g.isTrusted(peer) {
		return peer.String()
	}
	ip := peer
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		h := strings.TrimSpace(hops[i])
		if h == "" {
			continue
		}
		a, ok := plainAddr(h)
		if !ok {
			break
		}
		ip = a
		if !g.isTrusted(a) {
			break
		}
	}
	return ip.String()
}

func clean(v string) bool { return !strings.ContainsAny(v, "\r\n\x00") }

// headerList copies the visitor's headers (minus what only we may say), joined like Node does.
func headerList(r *http.Request) http.Header {
	out := http.Header{}
	for k, vs := range r.Header {
		lk := strings.ToLower(k)
		if describeDrop[lk] {
			continue
		}
		v := strings.Join(vs, ", ")
		if lk == "cookie" {
			v = strings.Join(vs, "; ")
		}
		if clean(v) {
			out[k] = []string{v}
		}
	}
	return out
}

func route(rawPath string) string {
	p, err := url.PathUnescape(rawPath)
	if err != nil {
		p = rawPath
	}
	lp := strings.ToLower(p)
	if lp == auth || strings.HasPrefix(lp, auth+"/") {
		return "hidden"
	}
	if strings.HasPrefix(p, sec) {
		return "fortress"
	}
	return ""
}

type answer struct {
	status int
	header http.Header
	body   []byte
}

func (g *guard) ask(ctx context.Context, method, uri string, h http.Header, host string, body []byte) (*answer, error) {
	var rd io.Reader
	if len(body) > 0 {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, g.base.Scheme+"://"+g.base.Host+uri, rd)
	if err != nil {
		return nil, err
	}
	req.Header = h
	req.Host = host
	res, err := g.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	n := 0
	for _, vs := range res.Header {
		n += len(vs)
	}
	if n > respMaxHeaders {
		return nil, errors.New("fortress: bad answer")
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, respMax+1))
	if err != nil || len(b) > respMax {
		return nil, errors.New("fortress: bad answer")
	}
	return &answer{res.StatusCode, res.Header, b}, nil
}

func reply(w http.ResponseWriter, status int, h http.Header, body []byte) {
	for k, vs := range h {
		if !respDrop[strings.ToLower(k)] {
			w.Header()[k] = vs
		}
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func text(w http.ResponseWriter, status int, msg string, extra ...string) {
	h := http.Header{"Content-Type": {"text/plain; charset=utf-8"}, "Cache-Control": {"no-store"}}
	for i := 0; i+1 < len(extra); i += 2 {
		h.Set(extra[i], extra[i+1])
	}
	reply(w, status, h, []byte(msg))
}

func unavailable(w http.ResponseWriter) { text(w, 503, "Service unavailable.\n", "Retry-After", "5") }
func tooBig(w http.ResponseWriter)      { text(w, 413, "Request too large.\n", "Connection", "close") }

func refusal(w http.ResponseWriter, v *answer) {
	real, err := strconv.Atoi(v.header.Get("X-Fortress-Status"))
	if err != nil {
		real = v.status
	}
	if real < 400 || real > 599 || real == 401 {
		real = 403
	}
	msg := "Access denied.\n"
	if real != 403 {
		msg = http.StatusText(real) + ".\n"
	}
	if ra := v.header.Get("Retry-After"); digits.MatchString(ra) {
		text(w, real, msg, "Retry-After", ra)
		return
	}
	text(w, real, msg)
}

// limited fails the read once the body passes the cap, so the handler never gets an oversized body whole.
type limited struct {
	rc   io.ReadCloser
	left int64
	over func()
}

func (l *limited) Read(p []byte) (int, error) {
	n, err := l.rc.Read(p)
	l.left -= int64(n)
	if l.left < 0 {
		l.over()
		return 0, errors.New("fortress: request body too large")
	}
	return n, err
}
func (l *limited) Close() error { return l.rc.Close() }

func (g *guard) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := g.clientIP(r)
		uri := r.RequestURI
		if uri == "" || !strings.HasPrefix(uri, "/") {
			uri = r.URL.RequestURI()
		}
		host := r.Host
		where := route(r.URL.EscapedPath())
		if where == "hidden" {
			text(w, 404, "Not found.\n")
			return
		}
		limit := g.maxBody
		if where == "fortress" {
			limit = secBodyMax
		}
		if cl := r.Header.Get("Content-Length"); cl != "" && (!digits.MatchString(cl) || len(cl) > 18) {
			tooBig(w)
			return
		}
		if r.ContentLength > limit {
			tooBig(w)
			return
		}
		h := headerList(r)
		h.Set("X-Forwarded-For", ip)

		if where == "fortress" {
			body, err := io.ReadAll(io.LimitReader(r.Body, secBodyMax+1))
			if err != nil || len(body) > secBodyMax {
				tooBig(w)
				return
			}
			a, err := g.ask(r.Context(), r.Method, uri, h, host, body)
			if err != nil {
				unavailable(w)
				return
			}
			reply(w, a.status, a.header, a.body)
			return
		}

		d := h.Clone()
		d.Set("X-Original-Uri", uri)
		d.Set("X-Original-Method", r.Method)
		v, err := g.ask(r.Context(), http.MethodGet, auth, d, host, nil)
		if err != nil {
			unavailable(w)
			return
		}
		if v.status == 401 { // no session yet: the check page, as nginx's error_page does
			p, err := g.ask(r.Context(), http.MethodGet, sec+"page", h, host, nil)
			if err != nil {
				unavailable(w)
				return
			}
			reply(w, p.status, p.header, p.body)
			return
		}
		if v.status < 200 || v.status > 299 {
			refusal(w, v)
			return
		}
		for _, k := range toAppDrop {
			r.Header.Del(k)
		}
		r.Header.Set("X-Forwarded-For", ip)
		r.Header.Set("X-Real-Ip", ip)
		for _, k := range fromFortress {
			if val := v.header.Get(k); val != "" {
				r.Header.Set(k, val)
			}
		}
		if r.Body != nil && r.Body != http.NoBody {
			r.Body = &limited{rc: r.Body, left: g.maxBody, over: func() { tooBig(w) }}
		}
		next.ServeHTTP(w, r)
	})
}
