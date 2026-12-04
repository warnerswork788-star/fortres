// Test fixture: a Go net/http app behind the Fortress middleware that relays every request (and WebSocket) it is
// allowed to see to the echo upstream, so the forward-auth attacks can check what got through.
// env: PORT, ECHO_PORT, FORTRESS_URL
package main

import (
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"

	fortress "github.com/warnerswork788-star/fortres/integrations/go"
)

func main() {
	echo, _ := url.Parse("http://127.0.0.1:" + os.Getenv("ECHO_PORT"))
	relay := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) { // no X-Forwarded-* of its own: the app sees what the guard set
			pr.SetURL(echo)
			pr.Out.Host = pr.In.Host
			pr.Out.URL.RawPath, pr.Out.URL.Path = pr.In.URL.RawPath, pr.In.URL.Path
			pr.Out.URL.RawQuery = pr.In.URL.RawQuery
			pr.Out.Header["X-Forwarded-For"] = pr.In.Header["X-Forwarded-For"] // Rewrite strips it; keep the guard's
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) { w.WriteHeader(502) },
	}
	guard, err := fortress.New(fortress.Options{URL: os.Getenv("FORTRESS_URL"), TrustedProxies: []string{"127.0.0.1/32"}})
	if err != nil {
		log.Fatal(err)
	}
	srv := &http.Server{Addr: "127.0.0.1:" + os.Getenv("PORT"), Handler: guard(relay)}
	log.Fatal(srv.ListenAndServe())
}
