package licensekit

import (
	"context"
	_ "embed"
	"errors"
	"html/template"
	"net/http"
	"time"
)

// PageOptions configure the License page. The zero value works.
type PageOptions struct {
	Name    string // product name shown in the title, e.g. "Moro AI"
	Support string // how customers reach you; default "Need a license key or a renewal? Contact us."
}

//go:embed page.html
var pageHTML string

//go:embed page.css
var pageCSS []byte

var page = template.Must(template.New("page").Parse(pageHTML))

// maxForm bounds a form post.
const maxForm = 8 << 10

type pageView struct {
	Name, Support string
	S             Status
	Error, Done   string
	Warn          bool
	MoveKey       string // a license key that is in use elsewhere, offered for Move here
}

// Handler returns a ready-made License page for web applications. Mount it
// behind your administrator sign-in:
//
//	mux.Handle("/settings/license/", http.StripPrefix("/settings/license",
//		requireAdmin(lic.Handler(licensekit.PageOptions{Name: "Moro AI"}))))
//
// An administrator sees the license and can activate with a license key or
// move the license here from another computer. The page needs no
// JavaScript, rejects cross-origin form posts and serves its stylesheet from
// its own path, so it works under a strict Content-Security-Policy.
func (l *License) Handler(opts PageOptions) http.Handler {
	if opts.Name == "" {
		opts.Name = "this app"
	}
	if opts.Support == "" {
		opts.Support = "Need a license key or a renewal? Contact us."
	}
	h := &pageHandler{lic: l, opts: opts}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /license.css", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		w.Header().Set("Cache-Control", "max-age=3600")
		w.Write(pageCSS)
	})
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) { h.render(w, http.StatusOK, pageView{}) })
	mux.HandleFunc("POST /{$}", h.post)
	return http.NewCrossOriginProtection().Handler(mux)
}

type pageHandler struct {
	lic  *License
	opts PageOptions
}

func (h *pageHandler) render(w http.ResponseWriter, status int, v pageView) {
	v.Name, v.Support, v.S = h.opts.Name, h.opts.Support, h.lic.Status()
	v.Warn = v.S.State == Active && !v.S.Perpetual && v.S.DaysLeft <= 30
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	page.Execute(w, v)
}

func (h *pageHandler) post(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxForm)
	ctx, cancel := context.WithTimeout(r.Context(), time.Minute)
	defer cancel()
	var err error
	var v pageView
	code := r.FormValue("code")
	switch r.FormValue("action") {
	case "activate":
		before := h.lic.Status()
		if err = h.lic.Activate(ctx, code); err == nil {
			v.Done = "Activated. " + h.lic.Status().Message
			if before.State == Active {
				v.Done = "Done. " + h.lic.Status().Message
			}
		} else if e, ok := errors.AsType[*Error](err); ok && e.Kind == KeyInUse {
			v.MoveKey = code
		}
	case "move":
		if err = h.lic.MoveHere(ctx, code); err == nil {
			v.Done = "Moved to this computer. " + h.lic.Status().Message
		}
	default:
		err = errors.New("unknown action")
	}
	if err != nil {
		v.Error = "That didn't work. Please try again."
		if e, ok := errors.AsType[*Error](err); ok && e.Message != "" {
			v.Error = e.Message
		}
		h.render(w, http.StatusUnprocessableEntity, v)
		return
	}
	h.render(w, http.StatusOK, v)
}
