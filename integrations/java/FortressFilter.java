package fortress;

import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.FilterConfig;
import jakarta.servlet.ReadListener;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletInputStream;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.URI;
import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import javax.net.ssl.SSLSocketFactory;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Fortress as a drop-in Servlet filter (Jakarta Servlet 5+: Spring Boot 3, Tomcat 10+, Jetty 11+, Quarkus...).
 * No dependencies beyond the JDK (17+) and the Servlet API; copy this one file.
 *
 * <pre>
 *   // Spring Boot
 *   &#64;Bean FilterRegistrationBean&lt;FortressFilter&gt; fortress() {
 *     var r = new FilterRegistrationBean&lt;&gt;(new FortressFilter("http://127.0.0.1:8000", List.of(), 10 &lt;&lt; 20));
 *     r.setOrder(Ordered.HIGHEST_PRECEDENCE); r.addUrlPatterns("/*"); return r;
 *   }
 *   // web.xml: &lt;filter&gt; fortress.FortressFilter, init-params url / trustedProxies (comma-separated) / maxBody;
 *   //          map it to /* FIRST, with dispatcher REQUEST.
 * </pre>
 *
 * Run Fortress next to your app with FORWARD_AUTH=nginx TRUSTED_PROXIES=127.0.0.1 (it never needs a public port).
 * Every request is described to Fortress (/.fortress/auth) before your app sees it, like nginx's auth_request:
 * allowed: your app, with X-Fortress-Verified / -Crawler / -Auth set by Fortress (never the client's copies),
 * getRemoteAddr() / X-Forwarded-For / X-Real-IP the real client and the body capped at maxBody;
 * no session: the "Checking your browser" page; refused: 403 / 429 / ...; Fortress down: 503 (fail closed).
 * /.fortress/* is passed to Fortress; /.fortress/auth is never reachable from outside. WebSocket handshakes are
 * ordinary requests to a filter, so they are judged too.
 */
public class FortressFilter implements Filter {
    static final String SEC = "/.fortress/";
    static final String AUTH = "/.fortress/auth";
    static final int SEC_BODY_MAX = 64 * 1024;
    static final int RESP_MAX = 2 * 1024 * 1024;
    static final int RESP_MAX_HEADERS = 100;     // a Fortress answer has a handful; more is a broken answer
    static final Set<String> SKIP = Set.of("x-original-uri", "x-original-url", "x-original-method",
            "x-forwarded-uri", "x-forwarded-method", "x-forwarded-host", "x-forwarded-for", "x-forwarded-proto",
            "x-forwarded-port", "x-forwarded-prefix", "x-real-ip", "forwarded", "host", "connection", "keep-alive",
            "proxy-connection", "te", "trailer", "transfer-encoding", "content-length", "expect", "http2-settings",
            "proxy-authorization", "upgrade");
    static final Set<String> TO_APP_DROP = Set.of("x-fortress-verified", "x-fortress-crawler", "x-fortress-auth",
            "x-original-url", "x-original-uri", "x-original-method", "x-rewrite-url", "x-http-method-override",
            "x-http-method", "x-method-override", "forwarded", "true-client-ip", "x-client-ip", "x-forwarded-for",
            "x-real-ip");
    static final List<String> FROM_FORTRESS = List.of("x-fortress-verified", "x-fortress-crawler", "x-fortress-auth");
    static final Set<String> RESP_DROP = Set.of("connection", "keep-alive", "transfer-encoding", "content-length",
            "trailer", "upgrade", ":status");

    private String fHost;
    private int fPort;
    private boolean tls;
    private final List<byte[][]> trusted = new ArrayList<>();
    private long maxBody = 10L << 20;
    private int timeoutMs = 5000;
    private boolean ready;

    /** For web.xml (init-params: url, trustedProxies, maxBody). */
    public FortressFilter() {
    }

    public FortressFilter(String url, List<String> trustedProxies, long maxBody) {
        configure(url, trustedProxies, maxBody);
    }

    @Override
    public void init(FilterConfig cfg) {
        if (ready) {
            return;
        }
        String tp = cfg.getInitParameter("trustedProxies");
        String mb = cfg.getInitParameter("maxBody");
        List<String> list = new ArrayList<>();
        if (tp != null) {
            for (String s : tp.split(",")) {
                if (!s.isBlank()) {
                    list.add(s.trim());
                }
            }
        }
        configure(cfg.getInitParameter("url"), list, mb == null ? 10L << 20 : Long.parseLong(mb.trim()));
    }

    private void configure(String url, List<String> trustedProxies, long max) {
        URI u = URI.create(url == null ? "http://127.0.0.1:8000" : url);
        if (!("http".equals(u.getScheme()) || "https".equals(u.getScheme())) || u.getHost() == null
                || u.getUserInfo() != null) {
            throw new IllegalArgumentException("fortress: url must be http(s)://host:port");
        }
        tls = "https".equals(u.getScheme());
        fHost = u.getHost();
        fPort = u.getPort() > 0 ? u.getPort() : (tls ? 443 : 80);
        for (String c : trustedProxies) {
            trusted.add(cidr(c));
        }
        maxBody = max;
        ready = true;
    }

    // ---------------------------------------------------------------- addresses
    static byte[] addr(String s) {
        if (s == null) {
            return null;
        }
        s = s.trim();
        if (s.startsWith("[") && s.endsWith("]")) {
            s = s.substring(1, s.length() - 1);
        }
        // literals only: never a DNS lookup
        if (!s.matches("[0-9.]+") && !s.matches("[0-9a-fA-F:.]+")) {
            return null;
        }
        if (s.matches("[0-9.]+") && !s.matches("(\\d{1,3}\\.){3}\\d{1,3}")) {
            return null;
        }
        try {
            byte[] b = InetAddress.getByName(s).getAddress();
            if (b.length == 16) {                       // ::ffff:a.b.c.d is a.b.c.d
                boolean mapped = b[10] == (byte) 0xff && b[11] == (byte) 0xff;
                for (int i = 0; i < 10 && mapped; i++) {
                    mapped = b[i] == 0;
                }
                if (mapped) {
                    return new byte[]{b[12], b[13], b[14], b[15]};
                }
            }
            return b;
        } catch (IOException e) {
            return null;
        }
    }

    static byte[][] cidr(String c) {
        String[] p = c.trim().split("/", 2);
        byte[] net = addr(p[0]);
        if (net == null) {
            throw new IllegalArgumentException("fortress: bad trustedProxies entry " + c);
        }
        int bits = p.length > 1 ? Integer.parseInt(p[1]) : net.length * 8;
        return new byte[][]{net, {(byte) bits}};
    }

    boolean isTrusted(byte[] a) {
        for (byte[][] n : trusted) {
            byte[] net = n[0];
            int bits = n[1][0] & 0xff;
            if (net.length != a.length) {
                continue;
            }
            boolean ok = true;
            for (int i = 0; i < bits && ok; i++) {
                int m = 0x80 >> (i % 8);
                ok = (net[i / 8] & m) == (a[i / 8] & m);
            }
            if (ok) {
                return true;
            }
        }
        return false;
    }

    static String text(byte[] a) {
        try {
            return InetAddress.getByAddress(a).getHostAddress();
        } catch (IOException e) {
            return "127.0.0.1";
        }
    }

    /** The visitor's address: the peer, or the right-most X-Forwarded-For hop your trusted proxies didn't add. */
    String clientIp(String peer, Enumeration<String> xff) {
        byte[] p = addr(peer);
        if (p == null) {
            return "127.0.0.1";
        }
        if (!isTrusted(p)) {
            return text(p);
        }
        List<String> hops = new ArrayList<>();
        for (String v : xff == null ? Collections.<String>emptyList() : Collections.list(xff)) {
            for (String h : v.split(",")) {
                if (!h.isBlank()) {
                    hops.add(h.trim());
                }
            }
        }
        byte[] ip = p;
        for (int i = hops.size() - 1; i >= 0; i--) {
            byte[] a = addr(hops.get(i));
            if (a == null) {
                break;
            }
            ip = a;
            if (!isTrusted(a)) {
                break;
            }
        }
        return text(ip);
    }

    // ---------------------------------------------------------------- requests to Fortress
    static String route(String rawPath) {
        String p;
        try {
            p = URLDecoder.decode(rawPath.replace("+", "%2B"), StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            p = rawPath;
        }
        String lp = p.toLowerCase(Locale.ROOT);
        if (lp.equals(AUTH) || lp.startsWith(AUTH + "/")) {
            return "hidden";
        }
        return p.startsWith(SEC) ? "fortress" : null;
    }

    Map<String, String> visitorHeaders(HttpServletRequest req) {
        Map<String, String> out = new LinkedHashMap<>();
        for (String name : Collections.list(req.getHeaderNames())) {
            String k = name.toLowerCase(Locale.ROOT);
            if (SKIP.contains(k)) {
                continue;
            }
            String v = String.join(k.equals("cookie") ? "; " : ", ", Collections.list(req.getHeaders(name)));
            if (v.indexOf('\r') < 0 && v.indexOf('\n') < 0 && v.indexOf('\0') < 0) {
                out.put(k, v);
            }
        }
        return out;
    }

    /** Fortress's answer: status, headers (lower-case name to values) and body. */
    record Answer(int status, Map<String, List<String>> headers, byte[] body) {
        String first(String name) {
            List<String> v = headers.get(name);
            return v == null || v.isEmpty() ? null : v.get(0);
        }
    }

    /**
     * One HTTP/1.1 request to Fortress. A plain socket, because Fortress must see the visitor's own Host header,
     * which java.net.http refuses to send without a JVM-wide setting.
     */
    Answer ask(String method, String path, Map<String, String> headers, String host, byte[] body) throws IOException {
        try (Socket sock = tls ? SSLSocketFactory.getDefault().createSocket() : new Socket()) {
            sock.connect(new InetSocketAddress(fHost, fPort), timeoutMs);
            sock.setSoTimeout(timeoutMs);
            StringBuilder sb = new StringBuilder(method).append(' ').append(path).append(" HTTP/1.1\r\n");
            sb.append("Host: ").append(host).append("\r\nConnection: close\r\n");
            for (Map.Entry<String, String> e : headers.entrySet()) {
                sb.append(e.getKey()).append(": ").append(e.getValue()).append("\r\n");
            }
            int n = body == null ? 0 : body.length;
            if (n > 0 || !("GET".equals(method) || "HEAD".equals(method))) {
                sb.append("Content-Length: ").append(n).append("\r\n");
            }
            OutputStream out = sock.getOutputStream();
            out.write(sb.append("\r\n").toString().getBytes(StandardCharsets.ISO_8859_1));
            if (n > 0) {
                out.write(body);
            }
            out.flush();
            InputStream in = new BufferedInputStream(sock.getInputStream());
            String status = line(in);
            String[] sp = status.split(" ", 3);
            if (sp.length < 2 || !sp[0].startsWith("HTTP/1.")) {
                throw new IOException("bad answer");
            }
            int code = Integer.parseInt(sp[1]);
            Map<String, List<String>> h = new LinkedHashMap<>();
            int count = 0;
            for (String l = line(in); !l.isEmpty(); l = line(in)) {
                if (++count > RESP_MAX_HEADERS) {
                    throw new IOException("too many headers");
                }
                int i = l.indexOf(':');
                if (i > 0) {
                    h.computeIfAbsent(l.substring(0, i).trim().toLowerCase(Locale.ROOT), k -> new ArrayList<>())
                            .add(l.substring(i + 1).trim());
                }
            }
            byte[] b;
            List<String> te = h.get("transfer-encoding");
            List<String> clen = h.get("content-length");
            if ("HEAD".equals(method) || code == 204 || code == 304) {
                b = new byte[0];
            } else if (te != null && String.join(",", te).toLowerCase(Locale.ROOT).contains("chunked")) {
                ByteArrayOutputStream acc = new ByteArrayOutputStream();
                for (int size = Integer.parseInt(line(in).split(";")[0].trim(), 16); size > 0;
                     size = Integer.parseInt(line(in).split(";")[0].trim(), 16)) {
                    if (acc.size() + size > RESP_MAX) {
                        throw new IOException("answer too large");
                    }
                    acc.write(in.readNBytes(size));
                    line(in);
                }
                b = acc.toByteArray();
            } else if (clen != null) {
                long len = Long.parseLong(clen.get(0));
                if (len > RESP_MAX) {
                    throw new IOException("answer too large");
                }
                b = in.readNBytes((int) len);
                if (b.length != len) {
                    throw new IOException("short answer");
                }
            } else {
                b = in.readNBytes(RESP_MAX + 1);
                if (b.length > RESP_MAX) {
                    throw new IOException("answer too large");
                }
            }
            return new Answer(code, h, b);
        }
    }

    private static String line(InputStream in) throws IOException {
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        for (int c = in.read(); c != '\n'; c = in.read()) {
            if (c < 0) {
                throw new IOException("connection closed");
            }
            if (b.size() > 16384) {
                throw new IOException("line too long");
            }
            b.write(c);
        }
        String s = b.toString(StandardCharsets.ISO_8859_1);
        return s.endsWith("\r") ? s.substring(0, s.length() - 1) : s;
    }

    // ---------------------------------------------------------------- answers
    static void reply(HttpServletResponse res, int status, Map<String, List<String>> headers, byte[] body)
            throws IOException {
        res.reset();
        res.setStatus(status);
        for (Map.Entry<String, List<String>> e : headers.entrySet()) {
            if (RESP_DROP.contains(e.getKey().toLowerCase(Locale.ROOT))) {
                continue;
            }
            for (String v : e.getValue()) {
                res.addHeader(e.getKey(), v);
            }
        }
        res.setContentLength(body.length);
        res.getOutputStream().write(body);
        res.flushBuffer();
    }

    static void text(HttpServletResponse res, int status, String msg, String... extra) throws IOException {
        Map<String, List<String>> h = new LinkedHashMap<>();
        h.put("Content-Type", List.of("text/plain; charset=utf-8"));
        h.put("Cache-Control", List.of("no-store"));
        for (int i = 0; i + 1 < extra.length; i += 2) {
            h.put(extra[i], List.of(extra[i + 1]));
        }
        reply(res, status, h, msg.getBytes(StandardCharsets.UTF_8));
    }

    static void unavailable(HttpServletResponse res) throws IOException {
        text(res, 503, "Service unavailable.\n", "Retry-After", "5");
    }

    static void tooBig(HttpServletResponse res) throws IOException {
        text(res, 413, "Request too large.\n", "Connection", "close");
    }

    static byte[] readAtMost(InputStream in, long max) throws IOException {
        byte[] b = in.readNBytes((int) Math.min(Integer.MAX_VALUE - 8, max + 1));
        return b.length > max ? null : b;
    }

    // ---------------------------------------------------------------- the filter
    @Override
    public void doFilter(ServletRequest sreq, ServletResponse sres, FilterChain chain)
            throws IOException, ServletException {
        HttpServletRequest req = (HttpServletRequest) sreq;
        HttpServletResponse res = (HttpServletResponse) sres;
        String ip = clientIp(req.getRemoteAddr(), req.getHeaders("X-Forwarded-For"));
        String uri = req.getRequestURI() + (req.getQueryString() == null ? "" : "?" + req.getQueryString());
        String host = req.getHeader("Host") == null ? "" : req.getHeader("Host");
        if (!host.matches("[A-Za-z0-9.:\\[\\]_-]*")) {       // it goes into our own request line to Fortress
            text(res, 400, "Bad request.\n");
            return;
        }
        String where = route(req.getRequestURI());
        if ("hidden".equals(where)) {
            text(res, 404, "Not found.\n");
            return;
        }
        String cl = req.getHeader("Content-Length");
        long limit = where != null ? SEC_BODY_MAX : maxBody;
        if (cl != null && (!cl.matches("\\d{1,18}") || Long.parseLong(cl) > limit)) {
            tooBig(res);
            return;
        }
        Map<String, String> pass = visitorHeaders(req);
        pass.put("X-Forwarded-For", ip);
        Answer v;
        try {
            if (where != null) {
                byte[] body = readAtMost(req.getInputStream(), SEC_BODY_MAX);
                if (body == null) {
                    tooBig(res);
                    return;
                }
                Answer a = ask(req.getMethod(), uri, pass, host, body);
                reply(res, a.status(), a.headers(), a.body());
                return;
            }
            Map<String, String> d = new LinkedHashMap<>(pass);
            d.put("X-Original-URI", uri);
            d.put("X-Original-Method", req.getMethod());
            v = ask("GET", AUTH, d, host, null);
            if (v.status() == 401) {                   // no session yet: the check page, as nginx's error_page does
                Answer p = ask("GET", SEC + "page", pass, host, null);
                reply(res, p.status(), p.headers(), p.body());
                return;
            }
        } catch (IOException | RuntimeException e) {
            unavailable(res);
            return;
        }
        if (v.status() < 200 || v.status() > 299) {
            int real;
            try {
                String xs = v.first("x-fortress-status");
                real = Integer.parseInt(xs == null ? "" + v.status() : xs);
            } catch (NumberFormatException e) {
                real = 403;
            }
            if (real < 400 || real > 599 || real == 401) {
                real = 403;
            }
            String ra = v.first("retry-after") == null ? "" : v.first("retry-after");
            String msg = real == 403 ? "Access denied.\n" : "Refused (" + real + ").\n";
            if (ra.matches("\\d+")) {
                text(res, real, msg, "Retry-After", ra);
            } else {
                text(res, real, msg);
            }
            return;
        }
        Map<String, String> grant = new LinkedHashMap<>();
        for (String k : FROM_FORTRESS) {
            if (v.first(k) != null) {
                grant.put(k, v.first(k));
            }
        }
        grant.put("x-forwarded-for", ip);
        grant.put("x-real-ip", ip);
        Guarded g = new Guarded(req, ip, grant, maxBody);
        if (cl == null && !"GET".equals(req.getMethod()) && !"HEAD".equals(req.getMethod())) {
            byte[] body = readAtMost(req.getInputStream(), maxBody);   // chunked: counted before your app reads it
            if (body == null) {
                tooBig(res);
                return;
            }
            g.buffered = body;
        }
        chain.doFilter(g, res);
    }

    /** The request as your app sees it: Fortress's headers, the real client, a capped body. */
    static final class Guarded extends HttpServletRequestWrapper {
        final String ip;
        final Map<String, String> grant;
        final long max;
        byte[] buffered;

        Guarded(HttpServletRequest r, String ip, Map<String, String> grant, long max) {
            super(r);
            this.ip = ip;
            this.grant = grant;
            this.max = max;
        }

        @Override
        public String getRemoteAddr() {
            return ip;
        }

        @Override
        public String getRemoteHost() {
            return ip;
        }

        @Override
        public String getHeader(String name) {
            String k = name.toLowerCase(Locale.ROOT);
            if (grant.containsKey(k)) {
                return grant.get(k);
            }
            return TO_APP_DROP.contains(k) ? null : super.getHeader(name);
        }

        @Override
        public Enumeration<String> getHeaders(String name) {
            String k = name.toLowerCase(Locale.ROOT);
            if (grant.containsKey(k)) {
                return Collections.enumeration(List.of(grant.get(k)));
            }
            return TO_APP_DROP.contains(k) ? Collections.emptyEnumeration() : super.getHeaders(name);
        }

        @Override
        public Enumeration<String> getHeaderNames() {
            List<String> names = new ArrayList<>();
            for (String n : Collections.list(super.getHeaderNames())) {
                if (!TO_APP_DROP.contains(n.toLowerCase(Locale.ROOT))) {
                    names.add(n);
                }
            }
            names.addAll(grant.keySet());
            return Collections.enumeration(names);
        }

        @Override
        public ServletInputStream getInputStream() throws IOException {
            InputStream in = buffered != null ? new ByteArrayInputStream(buffered) : super.getInputStream();
            ServletInputStream orig = buffered != null ? null : super.getInputStream();
            return new ServletInputStream() {
                long left = max;

                @Override
                public int read() throws IOException {
                    int c = in.read();
                    if (c >= 0 && --left < 0) {
                        throw new IOException("fortress: request body too large");
                    }
                    return c;
                }

                @Override
                public int read(byte[] b, int off, int len) throws IOException {
                    int n = in.read(b, off, len);
                    if (n > 0 && (left -= n) < 0) {
                        throw new IOException("fortress: request body too large");
                    }
                    return n;
                }

                @Override
                public boolean isFinished() {
                    try {
                        return orig == null ? in.available() == 0 : orig.isFinished();
                    } catch (IOException e) {
                        return true;
                    }
                }

                @Override
                public boolean isReady() {
                    return orig == null || orig.isReady();
                }

                @Override
                public void setReadListener(ReadListener l) {
                    if (orig == null) {
                        throw new IllegalStateException("fortress: blocking reads only for a buffered body");
                    }
                    orig.setReadListener(l);
                }
            };
        }
    }
}
