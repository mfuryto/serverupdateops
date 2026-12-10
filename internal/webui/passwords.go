package webui

import (
	"errors"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/mfuryto/serverupdateops/internal/discovery"
)

func rejectedPassword(err error) string {
	switch {
	case errors.Is(err, discovery.ErrAuth):
		return "ssh"
	case errors.Is(err, discovery.ErrSudoAuth), errors.Is(err, discovery.ErrDockerAccessSudo):
		return "sudo"
	default:
		return ""
	}
}

const maxPasswords = 32
const maxPasswordBytes = 512

type submittedPassword struct {
	Registration string `json:"registration,omitempty"`
	HostID       string `json:"host_id"`
	Destination  string `json:"destination"`
	Bastion      string `json:"bastion,omitempty"`
	SSH          string `json:"ssh_password,omitempty"`
	Sudo         string `json:"sudo_password,omitempty"`
}

type operationPasswords struct {
	Credentials []submittedPassword `json:"credentials,omitempty"`
}

func readOperationJSON(w http.ResponseWriter, r *http.Request, limit int64, destination any) bool {
	if r.Header.Get("X-ServerUpdateOps-Passwords") == "1" {
		// Bound JSON escaping and route data as well as password length.
		limit += maxPasswords * (12*maxPasswordBytes + 1024)
	}
	return readJSON(w, r, limit, destination)
}

func (d *dashboard) bindPasswords(w http.ResponseWriter, input *operationPasswords, allowSSH, allowSudo bool) ([]discovery.Password, bool) {
	defer clear(input.Credentials)
	if len(input.Credentials) > maxPasswords || (len(input.Credentials) != 0 && !allowSSH) {
		http.Error(w, "Passwords are unavailable for this action or the request has too many credentials.", http.StatusBadRequest)
		return nil, false
	}
	passwords := make([]discovery.Password, 0, len(input.Credentials))
	routes := make(map[[2]string]bool, len(input.Credentials))
	for _, item := range input.Credentials {
		route := [2]string{item.Destination, item.Bastion}
		if routes[route] || (item.SSH == "" && item.Sudo == "") || (item.Sudo != "" && !allowSudo) ||
			!validPassword(item.SSH) || !validPassword(item.Sudo) {
			clearPasswords(passwords)
			http.Error(w, "Use one valid credential entry per SSH route. Sudo passwords are accepted only for operations that require elevation.", http.StatusBadRequest)
			return nil, false
		}
		host, err := d.app.Host(item.HostID)
		if err != nil || host.Destination != item.Destination || host.Bastion != item.Bastion || host.Registration != item.Registration {
			clearPasswords(passwords)
			http.Error(w, "A password's inventory route changed. Refresh and review the route before continuing.", http.StatusConflict)
			return nil, false
		}
		routes[route] = true
		passwords = append(passwords, discovery.Password{
			Destination: host.Destination, Bastion: host.Bastion,
			SSH: []byte(item.SSH), Sudo: []byte(item.Sudo),
		})
	}
	return passwords, true
}

func validPassword(value string) bool {
	return len(value) <= maxPasswordBytes && utf8.ValidString(value) &&
		strings.IndexFunc(value, func(r rune) bool { return r < 32 || r == 127 }) < 0
}

func clearPasswords(passwords []discovery.Password) {
	for _, password := range passwords {
		clear(password.SSH)
		clear(password.Sudo)
	}
}

func passwordAction(action string) (ssh, sudo bool) {
	switch action {
	case "apt-start", "apt-continue", "apt-reconcile", "apt-helper-install", "docker-access-grant", "agent-install", "agent-reenroll":
		return true, true
	case "vendor-refresh", "apt-helper-setup", "apt-list-updates", "apt-fix-check", "apt-fix-plan", "docker-inventory", "docker-check-all", "docker-check-update", "docker-compare", "docker-find-tags", "docker-access-review", "docker-plan", "docker-approve", "docker-start", "docker-reconcile", "apt-plan", "apt-approve", "compose-register", "compose-plan",
		"agent-state", "agent-latest", "agent-apt-refresh", "agent-apt-upgrade", "agent-apt-upgrade-selected", "agent-apt-fix", "agent-compose-readiness", "agent-compose-stack-update", "agent-image-update",
		"compose-approve", "compose-start", "compose-reconcile", "compose-rollback":
		return true, false
	default:
		return false, false
	}
}
