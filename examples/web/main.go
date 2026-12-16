// Command licensekit-web shows how a web app mounts the ready-made License
// page and enforces the license. Real apps put the page behind their
// administrator sign-in.
//
// To try it, create a product in a Zurvan App Manager and replace the block
// in main with the one from the product's page.
package main

import (
	"flag"
	"log"
	"net/http"
	"os"

	"github.com/aqobadi/licensekit"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:47821", "listen address (keep it on loopback)")
	flag.Parse()
	// The block from the product's page in Zurvan App Manager. (This key is
	// the public test key from PROTOCOL.md; no real Manager has it.)
	lic, err := licensekit.Open(licensekit.Config{
		Product:   "example-app",
		Key:       "zk1-WG0YZTHQC1SG034JBJAH7KVTY115JFK0NVEWVWGHK0J0S3TPG7J0",
		ServerURL: "http://127.0.0.1:47820",
		StateDir:  os.Getenv("EXAMPLE_STATE_DIR"),
		DeviceID:  os.Getenv("EXAMPLE_DEVICE_ID"),
		Logf:      log.Printf,
	})
	if err != nil {
		log.Fatal(err)
	}
	defer lic.Close()
	mux := http.NewServeMux()
	// The License page. Wrap it in your admin authentication.
	mux.Handle("/license/", http.StripPrefix("/license", lic.Handler(licensekit.PageOptions{Name: "Example App"})))
	// Licensed work: check the license on every operation that needs it.
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		if lic.Status().State != licensekit.Active {
			http.Redirect(w, r, "/license/", http.StatusSeeOther)
			return
		}
		w.Write([]byte("Licensed work happens here. Export available: "))
		if lic.Has("export") {
			w.Write([]byte("yes\n"))
		} else {
			w.Write([]byte("no\n"))
		}
	})
	log.Printf("open http://%s", *addr)
	log.Fatal(http.ListenAndServe(*addr, mux))
}
