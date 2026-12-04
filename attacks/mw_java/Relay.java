// Test fixture: embedded Jetty 12 with integrations/java/FortressFilter in front of a servlet that relays every
// request it is allowed to see to the echo upstream, so the forward-auth attacks can check what got through.
// env: PORT, ECHO_PORT, FORTRESS_URL
import fortress.FortressFilter;
import jakarta.servlet.DispatcherType;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.eclipse.jetty.ee10.servlet.FilterHolder;
import org.eclipse.jetty.ee10.servlet.ServletContextHandler;
import org.eclipse.jetty.ee10.servlet.ServletHolder;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.ServerConnector;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.Collections;
import java.util.EnumSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

public class Relay {
    static final Set<String> NOT_SENT = Set.of("host", "connection", "content-length", "expect", "upgrade",
            "transfer-encoding", "keep-alive", "te", "trailer", "http2-settings");
    static final HttpClient CLIENT = HttpClient.newBuilder().proxy(HttpClient.Builder.NO_PROXY)
            .version(HttpClient.Version.HTTP_1_1).build();

    public static void main(String[] args) throws Exception {
        String echo = "http://127.0.0.1:" + System.getenv("ECHO_PORT");
        Server server = new Server();
        ServerConnector c = new ServerConnector(server);
        c.setHost("127.0.0.1");
        c.setPort(Integer.parseInt(System.getenv("PORT")));
        server.addConnector(c);
        ServletContextHandler ctx = new ServletContextHandler();
        ctx.setContextPath("/");
        ctx.addFilter(new FilterHolder(new FortressFilter(System.getenv("FORTRESS_URL"), List.of("127.0.0.1/32"),
                10L << 20)), "/*", EnumSet.of(DispatcherType.REQUEST));
        ctx.addServlet(new ServletHolder(new HttpServlet() {
            @Override
            protected void service(HttpServletRequest req, HttpServletResponse res) throws IOException {
                String uri = req.getRequestURI() + (req.getQueryString() == null ? "" : "?" + req.getQueryString());
                byte[] body = req.getInputStream().readAllBytes();
                HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(echo + uri)).method(req.getMethod(),
                        body.length == 0 ? HttpRequest.BodyPublishers.noBody()
                                : HttpRequest.BodyPublishers.ofByteArray(body));
                for (String n : Collections.list(req.getHeaderNames())) {
                    if (!NOT_SENT.contains(n.toLowerCase(Locale.ROOT))) {
                        for (String v : Collections.list(req.getHeaders(n))) {
                            b.header(n, v);
                        }
                    }
                }
                try {
                    HttpResponse<byte[]> r = CLIENT.send(b.build(), HttpResponse.BodyHandlers.ofByteArray());
                    res.setStatus(r.statusCode());
                    r.headers().map().forEach((k, vs) -> {
                        if (!NOT_SENT.contains(k.toLowerCase(Locale.ROOT)) && !k.startsWith(":")) {
                            vs.forEach(v -> res.addHeader(k, v));
                        }
                    });
                    res.getOutputStream().write(r.body());
                } catch (InterruptedException | IOException e) {
                    res.setStatus(502);
                }
            }
        }), "/*");
        server.setHandler(ctx);
        server.start();
        System.out.println("ready");
        server.join();
    }
}
