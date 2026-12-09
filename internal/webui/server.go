// Package webui serves the standalone inventory and assessment interface.
package webui

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/mfuryto/serverupdateops/internal/app"
)

const assessmentTimeout = 45 * time.Second

const DefaultPort = 8765

//go:embed assets/*
var assets embed.FS

type readOnlyTransport interface {
	app.PackageObserver
	app.ConfigurationInspector
}

type dashboard struct {
	app       app.App
	transport readOnlyTransport
	host      string
	code      string
	running   chan struct{}
}

// Serve listens on loopback. A non-nil publisher stores the access code
// for a managed service so its output can go to a log without the secret.
func Serve(ctx context.Context, a app.App, transport readOnlyTransport, output io.Writer, port int, publishCode func(string) error) error {
	listener, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		return err
	}
	defer listener.Close()

	var secret [32]byte
	rand.Read(secret[:])
	d := &dashboard{
		app: a, transport: transport, host: listener.Addr().String(),
		code: hex.EncodeToString(secret[:]), running: make(chan struct{}, 1),
	}
	server := &http.Server{
		Handler:           d,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      assessmentTimeout + 10*time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    8 << 10,
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}
	if publishCode != nil {
		if err := publishCode(d.code); err != nil {
			return err
		}
		_, err = fmt.Fprintf(output, "Open http://%s/ in a browser on this machine.\n", d.host)
	} else {
		_, err = fmt.Fprintf(output, "Open http://%s/ in a browser on this machine.\nAccess code: %s\nPress Ctrl+C to stop.\n", d.host, d.code)
	}
	if err != nil {
		return err
	}

	stop := context.AfterFunc(ctx, func() { _ = server.Close() })
	defer stop()
	err = server.Serve(listener)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func (d *dashboard) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")

	origin := r.Header.Values("Origin")
	sites := r.Header.Values("Sec-Fetch-Site")
	if r.Host != d.host || len(origin) > 1 || (len(origin) == 1 && origin[0] != "http://"+d.host) ||
		len(sites) > 1 || (len(sites) == 1 && sites[0] != "same-origin" && sites[0] != "none") {
		http.Error(w, "Request origin rejected.", http.StatusForbidden)
		return
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		http.Error(w, "Query strings are unavailable.", http.StatusBadRequest)
		return
	}

	switch r.URL.Path {
	case "/":
		d.asset(w, r, "index.html", "text/html; charset=utf-8")
	case "/dashboard.css":
		d.asset(w, r, "dashboard.css", "text/css; charset=utf-8")
	case "/dashboard.js":
		d.asset(w, r, "dashboard.js", "text/javascript; charset=utf-8")
	case "/api/inventory":
		if acceptMethod(w, r, http.MethodGet) && d.authorize(w, r) {
			inventory, err := d.app.Inventory()
			if err != nil {
				http.Error(w, "The local inventory could not be read.", http.StatusInternalServerError)
				return
			}
			writeJSON(w, inventory)
		}
	case "/api/assessment", "/api/inventory/hosts":
		if !acceptMethod(w, r, http.MethodPost) {
			return
		}
		if len(origin) != 1 {
			http.Error(w, "A same-origin request is required.", http.StatusForbidden)
			return
		}
		if !d.authorize(w, r) {
			return
		}
		if r.URL.Path == "/api/inventory/hosts" {
			d.addHost(w, r)
		} else {
			d.assess(w, r)
		}
	default:
		http.NotFound(w, r)
	}
}

func acceptMethod(w http.ResponseWriter, r *http.Request, method string) bool {
	if r.Method == method {
		return true
	}
	w.Header().Set("Allow", method)
	http.Error(w, "Method unavailable.", http.StatusMethodNotAllowed)
	return false
}

func (d *dashboard) authorize(w http.ResponseWriter, r *http.Request) bool {
	headers := r.Header.Values("Authorization")
	if len(headers) == 1 && subtle.ConstantTimeCompare([]byte(headers[0]), []byte("Bearer "+d.code)) == 1 {
		return true
	}
	http.Error(w, "Enter the access code from the terminal running ServerUpdateOps.", http.StatusUnauthorized)
	return false
}

func (d *dashboard) asset(w http.ResponseWriter, r *http.Request, name, contentType string) {
	if !acceptMethod(w, r, http.MethodGet) {
		return
	}
	data, err := assets.ReadFile("assets/" + name)
	if err != nil {
		http.Error(w, "Dashboard file unavailable.", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", contentType)
	_, _ = w.Write(data)
}

func writeJSON(w http.ResponseWriter, data any) {
	writeJSONStatus(w, http.StatusOK, data)
}

func writeJSONStatus(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

func readJSON(w http.ResponseWriter, r *http.Request, limit int64, destination any) bool {
	contentType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || contentType != "application/json" {
		http.Error(w, "A JSON request is required.", http.StatusUnsupportedMediaType)
		return false
	}
	body := http.MaxBytesReader(w, r.Body, limit)
	decoder := json.NewDecoder(body)
	decoder.DisallowUnknownFields()
	if decoder.Decode(destination) != nil || decoder.Decode(new(any)) != io.EOF {
		http.Error(w, "Send one valid JSON request.", http.StatusBadRequest)
		return false
	}
	return true
}

func (d *dashboard) addHost(w http.ResponseWriter, r *http.Request) {
	var host app.Host
	if !readJSON(w, r, 4096, &host) {
		return
	}
	switch err := d.app.AddHost(host); {
	case errors.Is(err, app.ErrInvalidHost):
		http.Error(w, err.Error(), http.StatusBadRequest)
	case errors.Is(err, app.ErrHostExists):
		http.Error(w, "That host ID is already registered.", http.StatusConflict)
	case err != nil:
		http.Error(w, "The local inventory could not be updated.", http.StatusInternalServerError)
	default:
		writeJSONStatus(w, http.StatusCreated, host)
	}
}

func (d *dashboard) assess(w http.ResponseWriter, r *http.Request) {
	var request struct {
		HostID string `json:"host_id"`
	}
	if !readJSON(w, r, 1024, &request) {
		return
	}
	if request.HostID == "" {
		http.Error(w, "Select one registered host.", http.StatusBadRequest)
		return
	}
	select {
	case d.running <- struct{}{}:
		defer func() { <-d.running }()
	default:
		http.Error(w, "An assessment is already running. Try again when it finishes.", http.StatusTooManyRequests)
		return
	}
	host, err := d.app.Host(request.HostID)
	if err != nil {
		http.Error(w, "The selected host is unavailable in the local inventory.", http.StatusBadRequest)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), assessmentTimeout)
	defer cancel()
	result := d.assessment(ctx, host.ID)
	writeJSON(w, result)
}
