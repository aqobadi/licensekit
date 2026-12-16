package licensekit

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"time"
)

// PageOptions configure the License page. The zero value works.
type PageOptions struct {
	Name    string // product name shown in the title, e.g. "Moro AI"
	Support string // how customers reach you; default "Need a license key or renewal code? Contact us."
}

//go:embed page.html
var pageHTML string

//go:embed page.css
var pageCSS []byte

var page = template.Must(template.New("page").Parse(pageHTML))

// maxUpload bounds a license file or form post.
const maxUpload = 64 << 10

type pageView struct {
	Name, Support string
	S             Status
	Error, Done   string
	Warn          bool
	MoveKey       string // a license key that is in use elsewhere, offered for Move here
	Activation    string // the public offline activation page, if there is a server
}

// Handler returns a ready-made License page for web applications. Mount it
// behind your administrator sign-in:
//
//	mux.Handle("/settings/license/", http.StripPrefix("/settings/license",
//		requireAdmin(lic.Handler(licensekit.PageOptions{Name: "Moro AI"}))))
//
// An administrator can activate with a license key, move the license here
// from another computer, apply a renewal code, open a license file, save a
// request file when there is no internet, and deactivate the computer. The
// page needs no JavaScript, rejects cross-origin form posts and serves its
// stylesheet from its own path, so it works under a strict
// Content-Security-Policy.
func (l *License) Handler(opts PageOptions) http.Handler {
	if opts.Name == "" {
		opts.Name = "this app"
	}
	if opts.Support == "" {
		opts.Support = "Need a license key or renewal code? Contact us."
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
	if h.lic.server != "" {
		v.Activation = h.lic.server + "/activate"
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	page.Execute(w, v)
}

func (h *pageHandler) post(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxUpload+4096)
	ctx, cancel := context.WithTimeout(r.Context(), time.Minute)
	defer cancel()
	var err error
	var v pageView
	code := r.FormValue("code")
	switch r.FormValue("action") {
	case "enter":
		before := h.lic.Status()
		if err = h.lic.Enter(ctx, code); err == nil {
			v.Done = "Done. " + h.lic.Status().Message
			if before.State == NotActivated {
				v.Done = "Activated. " + h.lic.Status().Message
			}
		} else if e, ok := errors.AsType[*Error](err); ok && e.Kind == KeyInUse {
			v.MoveKey = code
		}
	case "move":
		if err = h.lic.MoveHere(ctx, code); err == nil {
			v.Done = "Moved to this computer. " + h.lic.Status().Message
		}
	case "file":
		var data []byte
		if f, _, ferr := r.FormFile("file"); ferr == nil {
			data, err = io.ReadAll(io.LimitReader(f, maxUpload))
			f.Close()
		}
		if err == nil {
			if err = h.lic.Apply(string(data)); err == nil {
				v.Done = "License file installed. " + h.lic.Status().Message
			}
		}
	case "request":
		name, content, rerr := h.lic.RequestFile(code)
		if rerr == nil {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", name))
			w.Header().Set("Cache-Control", "no-store")
			w.Write(content)
			return
		}
		err = rerr
	case "deactivate":
		if err = h.lic.Deactivate(ctx); err == nil {
			v.Done = "This computer is deactivated. Use your license key to activate another computer."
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
