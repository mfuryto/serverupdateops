package webui

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/mfuryto/serverupdateops/internal/local"
)

var errSessionMismatch = errors.New("browser session unavailable")

const browserSessionFile = "browser-session.json"
const browserSessionLifetime = 30 * 24 * time.Hour

type browserSession struct {
	Digest  string    `json:"sha256"`
	Expires time.Time `json:"expires"`
}

func (d *dashboard) browserSession(w http.ResponseWriter, r *http.Request) {
	if d.sessionStore == "" {
		http.Error(w, "Remembering sign-in is available with the local user service.", http.StatusServiceUnavailable)
		return
	}
	var request struct {
		Remember bool `json:"remember"`
	}
	if !readJSON(w, r, 128, &request) {
		return
	}

	token := requestToken(r)
	if request.Remember && !sameToken(token, d.code) {
		http.Error(w, "Enter the current access code to remember this browser.", http.StatusUnauthorized)
		return
	}
	var replacement string
	err := d.sessionStore.WithLock(true, func(tx local.Tx) error {
		if !request.Remember && !matchesSession(tx, token) {
			// This browser was already signed out or replaced.
			return nil
		}
		session := browserSession{}
		if request.Remember {
			replacement = randomToken()
			session = browserSession{Digest: tokenDigest(replacement), Expires: time.Now().Add(browserSessionLifetime)}
		}
		data, err := json.Marshal(session)
		if err != nil {
			return err
		}
		return tx.Replace(browserSessionFile, data)
	})
	if err != nil {
		http.Error(w, "The local browser session could not be saved or cleared.", http.StatusInternalServerError)
		return
	}
	writeJSON(w, struct {
		Token string `json:"token,omitempty"`
	}{replacement})
}

func randomToken() string {
	var secret [32]byte
	rand.Read(secret[:])
	return hex.EncodeToString(secret[:])
}

func requestToken(r *http.Request) string {
	headers := r.Header.Values("Authorization")
	if len(headers) == 1 {
		token, ok := strings.CutPrefix(headers[0], "Bearer ")
		if ok && token != "" {
			return token
		}
	}
	return ""
}

func sameToken(provided, expected string) bool {
	return provided != "" && subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) == 1
}

func tokenDigest(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func matchesSession(tx local.Tx, token string) bool {
	data, err := tx.ReadLimit(browserSessionFile, 512)
	var session browserSession
	return err == nil && json.Unmarshal(data, &session) == nil && time.Now().Before(session.Expires) &&
		sameToken(tokenDigest(token), session.Digest)
}

func (d *dashboard) rememberedSession(token string) bool {
	return len(token) == 64 && d.sessionStore != "" && d.sessionStore.WithLock(false, func(tx local.Tx) error {
		if matchesSession(tx, token) {
			return nil
		}
		return errSessionMismatch
	}) == nil
}
