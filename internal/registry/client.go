package registry

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const (
	ociIndex       = "application/vnd.oci.image.index.v1+json"
	dockerIndex    = "application/vnd.docker.distribution.manifest.list.v2+json"
	ociManifest    = "application/vnd.oci.image.manifest.v1+json"
	dockerManifest = "application/vnd.docker.distribution.manifest.v2+json"
	ociConfig      = "application/vnd.oci.image.config.v1+json"
	dockerConfig   = "application/vnd.docker.container.image.v1+json"
	maxDocument    = 2 << 20
	manifestAccept = ociIndex + ", " + dockerIndex + ", " + ociManifest + ", " + dockerManifest
)

var (
	defaultTransport = func() *http.Transport {
		transport := http.DefaultTransport.(*http.Transport).Clone()
		transport.MaxResponseHeaderBytes = 32 << 10
		return transport
	}()
	bearerToken = regexp.MustCompile(`^[A-Za-z0-9._~+/-]+=*$`)
	// Docker/Distribution uses quoted auth parameters. Separate matches with
	// explicit commas and reject duplicate fields and unparsed suffixes.
	authParameter = regexp.MustCompile(`^([A-Za-z]+)="([^"\\]*)"(?:[ \t]*,[ \t]*|$)`)
)

type Client struct {
	// TokenOrigin is an optional explicit HTTPS authority for a separate issuer.
	TokenOrigin string
	transport   http.RoundTripper
	credentials credentialProvider
}

type Resolver interface {
	Resolve(context.Context, Reference, Platform) (Resolved, error)
}

type Resolved struct {
	ReferenceDigest string   `json:"reference_digest"`
	ManifestDigest  string   `json:"manifest_digest"`
	ConfigDigest    string   `json:"config_digest"`
	Platform        Platform `json:"platform"`
}

type descriptor struct {
	MediaType string   `json:"mediaType"`
	Digest    string   `json:"digest"`
	Size      int64    `json:"size"`
	Platform  Platform `json:"platform"`
}

type manifestDocument struct {
	SchemaVersion int          `json:"schemaVersion"`
	MediaType     string       `json:"mediaType"`
	Config        descriptor   `json:"config"`
	Manifests     []descriptor `json:"manifests"`
	Layers        []descriptor `json:"layers"`
}

type session struct {
	client      *http.Client
	ref         Reference
	tokenOrigin string
	credentials credentialProvider
	auth        string
}

func (c Client) Resolve(ctx context.Context, ref Reference, platform Platform) (Resolved, error) {
	if !ref.Valid() {
		return Resolved{}, ErrReference
	}
	if !platform.valid() {
		return Resolved{}, ErrPlatform
	}
	if c.TokenOrigin != "" && !validAuthority(c.TokenOrigin) {
		return Resolved{}, ErrTokenOrigin
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	s := c.newSession(ref)
	platform = platform.normalized()
	current := descriptor{}
	selector := ref.Selector
	var resolved Resolved
	for depth := 0; depth < 4; depth++ {
		body, headers, err := s.fetch(ctx, "manifests", selector, manifestAccept)
		if err != nil {
			return Resolved{}, err
		}
		sum, err := verifyContent(body, headers, selector, current)
		if err != nil {
			return Resolved{}, err
		}
		if depth == 0 {
			resolved.ReferenceDigest = sum
		}
		var doc manifestDocument
		media, _, _ := mime.ParseMediaType(headers.Get("Content-Type"))
		if json.Unmarshal(body, &doc) != nil || doc.SchemaVersion != 2 ||
			(doc.MediaType != "" && doc.MediaType != media) ||
			(current.MediaType != "" && current.MediaType != media) {
			return Resolved{}, ErrManifest
		}
		switch media {
		case ociIndex, dockerIndex:
			current, err = selectPlatform(doc.Manifests, platform)
			if err != nil {
				return Resolved{}, err
			}
			selector = current.Digest
		case ociManifest, dockerManifest:
			if doc.Layers == nil || !validDescriptor(doc.Config) ||
				(doc.Config.MediaType != ociConfig && doc.Config.MediaType != dockerConfig) {
				return Resolved{}, ErrManifest
			}
			config, headers, err := s.fetch(ctx, "blobs", doc.Config.Digest, "application/octet-stream, application/json")
			if err != nil {
				return Resolved{}, err
			}
			if _, err := verifyContent(config, headers, doc.Config.Digest, doc.Config); err != nil {
				return Resolved{}, err
			}
			var actual Platform
			if json.Unmarshal(config, &actual) != nil || !actual.valid() || actual.normalized() != platform {
				return Resolved{}, ErrPlatform
			}
			resolved.ManifestDigest, resolved.ConfigDigest, resolved.Platform = sum, doc.Config.Digest, platform
			return resolved, nil
		default:
			return Resolved{}, ErrManifest
		}
	}
	return Resolved{}, ErrManifest
}

func validDescriptor(d descriptor) bool {
	return ValidDigest(d.Digest) && d.Size > 0 && d.Size <= maxDocument
}

func selectPlatform(descriptors []descriptor, platform Platform) (descriptor, error) {
	var match descriptor
	for _, item := range descriptors {
		if !item.Platform.valid() || item.Platform.normalized() != platform {
			continue
		}
		switch item.MediaType {
		case ociManifest, dockerManifest, ociIndex, dockerIndex:
		default:
			continue
		}
		if !validDescriptor(item) {
			return descriptor{}, ErrManifest
		}
		if match.Digest != "" && (match.Digest != item.Digest || match.Size != item.Size || match.MediaType != item.MediaType) {
			return descriptor{}, ErrPlatform
		}
		match = item
	}
	if match.Digest == "" {
		return descriptor{}, ErrPlatform
	}
	return match, nil
}

func verifyContent(body []byte, headers http.Header, selector string, expected descriptor) (string, error) {
	sum := sha256.Sum256(body)
	digest := "sha256:" + hex.EncodeToString(sum[:])
	if (ValidDigest(selector) && selector != digest) ||
		(expected.Digest != "" && (expected.Digest != digest || expected.Size != int64(len(body)))) {
		return "", ErrIntegrity
	}
	for _, header := range headers.Values("Docker-Content-Digest") {
		if header != digest {
			return "", ErrIntegrity
		}
	}
	return digest, nil
}

func (c Client) newSession(ref Reference) session {
	provider := c.credentials
	if provider == nil {
		provider = dockerCredentials
	}
	transport := c.transport
	if transport == nil {
		transport = defaultTransport
	}
	return session{
		client: &http.Client{
			Transport:     transport,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		ref: ref, tokenOrigin: c.TokenOrigin, credentials: provider,
	}
}

func (s *session) fetch(ctx context.Context, category, selector, accept string) ([]byte, http.Header, error) {
	u := url.URL{Scheme: "https", Host: s.ref.Registry, Path: "/v2/" + s.ref.Repository + "/" + category + "/" + selector}
	body, headers, err := s.fetchWithAuth(ctx, u, accept)
	if !errors.Is(err, ErrRedirect) || category != "blobs" || s.ref.Registry != "registry-1.docker.io" {
		return body, headers, err
	}
	location, parseErr := url.Parse(headers.Get("Location"))
	if parseErr != nil || !validHTTPS(location) || location.Host != "production.cloudfront.docker.com" {
		return nil, nil, ErrRedirect
	}
	// Fetch only the config blob, without registry credentials or further redirects.
	// Resolve still verifies the bytes against the manifest's descriptor.
	return s.get(ctx, *location, http.Header{"Accept": {accept}}, "", maxDocument)
}

func (s *session) fetchWithAuth(ctx context.Context, u url.URL, accept string) ([]byte, http.Header, error) {
	headers := http.Header{"Accept": {accept}}
	body, headersOut, err := s.get(ctx, u, headers, s.auth, maxDocument)
	if !errors.Is(err, ErrAuth) {
		return body, headersOut, err
	}
	if s.auth != "" {
		return nil, nil, ErrAuth
	}
	s.auth, err = s.authorize(ctx, headersOut.Values("WWW-Authenticate"))
	if err != nil {
		return nil, nil, err
	}
	return s.get(ctx, u, headers, s.auth, maxDocument)
}

func (s *session) get(ctx context.Context, u url.URL, headers http.Header, auth string, max int64) ([]byte, http.Header, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, nil, ErrRegistry
	}
	req.Header = headers.Clone()
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, nil, ErrRegistry
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusUnauthorized, http.StatusForbidden:
		return nil, resp.Header, ErrAuth
	case http.StatusNotFound:
		return nil, nil, ErrNotFound
	case http.StatusOK:
	default:
		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			return nil, resp.Header, ErrRedirect
		}
		return nil, nil, ErrRegistry
	}
	body, err := boundedRead(resp.Body, max)
	return body, resp.Header, err
}

func (s *session) authorize(ctx context.Context, challenges []string) (string, error) {
	var basic bool
	for _, challenge := range challenges {
		scheme, rest, _ := strings.Cut(strings.TrimSpace(challenge), " ")
		switch {
		case strings.EqualFold(scheme, "Bearer"):
			params, err := parseAuthParameters(rest)
			if err != nil {
				return "", err
			}
			realm, err := url.Parse(params["realm"])
			if err != nil || !validHTTPS(realm) || realm.RawQuery != "" {
				return "", ErrTokenOrigin
			}
			dockerHub := s.ref.Registry == "registry-1.docker.io" && realm.Host == "auth.docker.io" &&
				realm.EscapedPath() == "/token" && params["service"] == "registry.docker.io"
			if !dockerHub && realm.Host != s.ref.Registry && realm.Host != s.tokenOrigin {
				return "", TokenOriginError{Registry: s.ref.Registry, Origin: "https://" + realm.Host}
			}
			if len(params["service"]) > 256 {
				return "", ErrAuth
			}
			query := url.Values{"scope": {"repository:" + s.ref.Repository + ":pull"}}
			if params["service"] != "" {
				query.Set("service", params["service"])
			}
			realm.RawQuery = query.Encode()
			creds, err := s.credentials(ctx, s.ref.Registry)
			if err != nil {
				return "", ErrAuth
			}
			data, _, err := s.get(ctx, *realm, http.Header{"Accept": {"application/json"}}, basicAuth(creds), credentialLimit)
			if err != nil {
				return "", err
			}
			var token struct {
				Token       string `json:"token"`
				AccessToken string `json:"access_token"`
			}
			if json.Unmarshal(data, &token) != nil || (token.Token != "" && token.AccessToken != "" && token.Token != token.AccessToken) {
				return "", ErrAuth
			}
			if token.Token == "" {
				token.Token = token.AccessToken
			}
			if !bearerToken.MatchString(token.Token) {
				return "", ErrAuth
			}
			return "Bearer " + token.Token, nil
		case strings.EqualFold(scheme, "Basic"):
			basic = true
		}
	}
	if basic {
		creds, err := s.credentials(ctx, s.ref.Registry)
		if err == nil && creds.Username != "" && creds.Secret != "" {
			return basicAuth(creds), nil
		}
	}
	return "", ErrAuth
}

func basicAuth(creds credentials) string {
	if creds.Username == "" {
		return ""
	}
	req := http.Request{Header: make(http.Header)}
	req.SetBasicAuth(creds.Username, creds.Secret)
	return req.Header.Get("Authorization")
}

func parseAuthParameters(raw string) (map[string]string, error) {
	result := make(map[string]string)
	if len(raw) > credentialLimit {
		return nil, ErrAuth
	}
	for raw = strings.TrimSpace(raw); raw != ""; {
		match := authParameter.FindStringSubmatch(raw)
		if match == nil {
			return nil, ErrAuth
		}
		key := strings.ToLower(match[1])
		if _, exists := result[key]; exists {
			return nil, ErrAuth
		}
		result[key] = match[2]
		raw = raw[len(match[0]):]
	}
	return result, nil
}

func boundedRead(reader io.Reader, max int64) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(reader, max+1))
	if err != nil || int64(len(body)) > max {
		return nil, ErrRegistry
	}
	return body, nil
}
