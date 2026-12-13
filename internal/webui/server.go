// Package webui serves the standalone browser interface.
package webui

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mfuryto/serverupdateops/internal/app"
	"github.com/mfuryto/serverupdateops/internal/discovery"
	"github.com/mfuryto/serverupdateops/internal/local"
	"github.com/mfuryto/serverupdateops/internal/registry"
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
	app             app.App
	transport       readOnlyTransport
	host            string
	sessionStore    local.Store
	agentCheck      sync.Mutex
	keyring         credentialKeyring
	code            string
	running         chan struct{}
	operations      operations
	ctx             context.Context
	vendorFetch     func(context.Context, string, string) (app.VendorIntelligenceStatus, error)
	registryFor     func(string) registry.Resolver
	clientUpdate    *ClientUpdate
	clientAgentWake chan struct{}
}

// Serve listens on loopback. A managed-service publisher stores credentials
// outside the log. Interactive sessions print them to the operator terminal.
func Serve(ctx context.Context, a app.App, transport readOnlyTransport, output io.Writer, port int, publishCode func(string) error, updater *ClientUpdate) error {
	listener, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		return err
	}
	defer listener.Close()

	d := &dashboard{
		app: a, transport: transport, host: listener.Addr().String(), keyring: desktopKeyring{},
		code:    randomToken(),
		running: make(chan struct{}, 1), ctx: ctx,
		clientUpdate:    updater,
		clientAgentWake: make(chan struct{}, 1),
		vendorFetch:     a.FetchVendorIntelligence,
		registryFor:     func(origin string) registry.Resolver { return registry.Client{TokenOrigin: origin} },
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
		d.sessionStore = local.Store(filepath.Join(string(a.StateDir), "browser-session"))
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

	go d.runFleetScheduler(ctx)
	agentUpdatesDone := make(chan struct{})
	go func() {
		defer close(agentUpdatesDone)
		for {
			d.resumeClientAgentBatch(ctx)
			select {
			case <-ctx.Done():
				return
			case <-d.clientAgentWake:
			}
		}
	}()
	stop := context.AfterFunc(ctx, func() { _ = server.Close() })
	defer stop()
	err = server.Serve(listener)
	if errors.Is(err, http.ErrServerClosed) {
		d.operations.wait()
		<-agentUpdatesDone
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
	case "/maintenance.js":
		d.asset(w, r, "maintenance.js", "text/javascript; charset=utf-8")
	case "/api/inventory":
		if acceptMethod(w, r, http.MethodGet) && d.authorize(w, r) {
			inventory, err := d.app.Inventory()
			if err != nil {
				http.Error(w, "The local inventory could not be read.", http.StatusInternalServerError)
				return
			}
			channel, _ := InstalledBranch()
			writeJSON(w, struct {
				app.Inventory
				RememberSignIn bool                  `json:"remember_sign_in"`
				SavedPasswords map[string]savedRoles `json:"saved_passwords,omitempty"`
				ClientBuild    string                `json:"client_build"`
				ClientUpdate   bool                  `json:"client_update"`
				ClientChannel  string                `json:"client_channel,omitempty"`
			}{inventory, d.sessionStore != "", d.savedPasswordStatus(inventory.Hosts), clientBuildLabel(), d.clientUpdate != nil, channel})
		}
	case "/api/fleet":
		if acceptMethod(w, r, http.MethodGet) && d.authorize(w, r) {
			d.fleet(w)
		}
	case "/api/fleet/schedule":
		if !acceptMethod(w, r, http.MethodPost) {
			return
		}
		if len(origin) != 1 {
			http.Error(w, "A same-origin request is required.", http.StatusForbidden)
			return
		}
		if d.authorize(w, r) {
			d.setFleetSchedule(w, r)
		}
	case "/api/client-update":
		d.clientUpdateRequest(w, r, len(origin) == 1)
	case "/api/browser-session", "/api/inventory/passwords", "/api/assessment", "/api/inventory/hosts", "/api/inventory/hosts/edit", "/api/inventory/hosts/delete", "/api/inventory/ssh-check":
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
		switch r.URL.Path {
		case "/api/browser-session":
			d.browserSession(w, r)
		case "/api/inventory/passwords":
			d.managePasswords(w, r)
		case "/api/inventory/hosts":
			d.addHost(w, r)
		case "/api/inventory/hosts/edit":
			d.editHost(w, r)
		case "/api/inventory/hosts/delete":
			d.deleteHost(w, r)
		default:
			d.assess(w, r, r.URL.Path == "/api/inventory/ssh-check")
		}
	default:
		if action, ok := strings.CutPrefix(r.URL.Path, "/api/maintenance/"); ok {
			d.maintenance(w, r, action, len(origin) == 1)
		} else {
			http.NotFound(w, r)
		}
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
	token := requestToken(r)
	if sameToken(token, d.code) || d.rememberedSession(token) {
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
		http.Error(w, err.Error(), http.StatusConflict)
	case err != nil:
		http.Error(w, "The local inventory could not be updated.", http.StatusInternalServerError)
	default:
		d.writeSavedHost(w, http.StatusCreated, host.ID)
	}
}

func (d *dashboard) editHost(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Before app.Host `json:"before"`
		After  app.Host `json:"after"`
	}
	if !readJSON(w, r, 2*local.MaxSize+128, &input) {
		return
	}
	d.changeInventory(w, func() error { return d.app.UpdateHost(input.Before, input.After) }, input.After.ID)
}

func (d *dashboard) deleteHost(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Before  app.Host `json:"before"`
		Confirm string   `json:"confirm"`
	}
	if !readJSON(w, r, local.MaxSize+128, &input) {
		return
	}
	if input.Confirm == "" || input.Confirm != input.Before.ID {
		http.Error(w, "Type the exact host ID to remove this server.", http.StatusBadRequest)
		return
	}
	d.changeInventory(w, func() error { return d.app.DeleteHost(input.Before) }, "")
}

func (d *dashboard) changeInventory(w http.ResponseWriter, change func() error, id string) {
	select {
	case d.running <- struct{}{}:
		defer func() { <-d.running }()
	default:
		http.Error(w, "An assessment or maintenance operation is active. Try again when it finishes.", http.StatusTooManyRequests)
		return
	}
	if d.clientUpdate != nil && d.clientUpdate.Status().State == "installing" {
		http.Error(w, "Wait for the client update to finish before editing the inventory.", http.StatusConflict)
		return
	}
	switch err := change(); {
	case errors.Is(err, app.ErrInvalidHost):
		http.Error(w, err.Error(), http.StatusBadRequest)
	case errors.Is(err, app.ErrNoHost):
		http.Error(w, "That server is no longer in the inventory. Refresh and try again.", http.StatusNotFound)
	case errors.Is(err, app.ErrHostEdited), errors.Is(err, app.ErrHostRollout), errors.Is(err, app.ErrHostProject),
		errors.Is(err, app.ErrHostExists):
		http.Error(w, err.Error(), http.StatusConflict)
	case errors.Is(err, local.ErrLocked):
		http.Error(w, "A rollout is active. Try again when it finishes.", http.StatusConflict)
	case err != nil:
		http.Error(w, "The local inventory could not be updated.", http.StatusInternalServerError)
	default:
		if id == "" {
			writeJSON(w, nil)
		} else {
			d.writeSavedHost(w, http.StatusOK, id)
		}
	}
}

func (d *dashboard) writeSavedHost(w http.ResponseWriter, status int, id string) {
	saved, err := d.app.Host(id)
	if err != nil {
		http.Error(w, "The inventory changed. Reload the host list.", http.StatusConflict)
		return
	}
	writeJSONStatus(w, status, saved)
}

func (d *dashboard) assess(w http.ResponseWriter, r *http.Request, sshCheck bool) {
	var request struct {
		operationPasswords
		HostID string `json:"host_id"`
	}
	defer func() { clear(request.Credentials) }()
	if !readOperationJSON(w, r, 1024, &request) {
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
	if d.clientUpdate != nil && d.clientUpdate.Status().State == "installing" {
		http.Error(w, "Wait for the client update to finish before checking a server.", http.StatusConflict)
		return
	}
	host, err := d.app.Host(request.HostID)
	if err != nil {
		http.Error(w, "The selected host is unavailable in the local inventory.", http.StatusBadRequest)
		return
	}

	passwords, ok := d.bindPasswords(r.Context(), w, &request.operationPasswords, true, false)
	if !ok {
		return
	}
	defer clearPasswords(passwords)
	ctx, cancel := context.WithTimeout(r.Context(), assessmentTimeout)
	defer cancel()
	ctx = discovery.WithPasswords(ctx, passwords)
	if sshCheck {
		transport, ok := d.transport.(app.Discoverer)
		if !ok {
			http.Error(w, "SSH discovery is unavailable.", http.StatusServiceUnavailable)
			return
		}
		result, err := d.app.DiscoverHost(ctx, host.ID, transport)
		if err != nil {
			if field := rejectedPassword(err); field != "" {
				w.Header().Set("X-ServerUpdateOps-Rejected-Password", field)
			}
			http.Error(w, assessmentError(err), http.StatusBadGateway)
			return
		}
		writeJSON(w, result)
		return
	}
	result := d.assessment(ctx, host.ID)
	writeJSON(w, result)
}
