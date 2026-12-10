// Package registry resolves Distribution image metadata without pulling layers.
package registry

import (
	"errors"
	"net/url"
	"regexp"
	"strings"
)

var (
	ErrReference   = errors.New("image must name an explicit registry, repository and tag or SHA-256 digest")
	ErrPlatform    = errors.New("registry image does not uniquely identify the requested platform")
	ErrManifest    = errors.New("invalid or unsupported registry manifest or image config")
	ErrIntegrity   = errors.New("registry content does not match its digest or descriptor")
	ErrRegistry    = errors.New("registry metadata request failed")
	ErrNotFound    = errors.New("registry metadata was not found")
	ErrAuth        = errors.New("registry authentication failed or is unsupported")
	ErrTokenOrigin = errors.New("registry token endpoint is outside the allowed HTTPS origins")
	ErrRedirect    = errors.New("registry redirects are disabled")
	hostPattern    = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?(?::[0-9]{1,5})?$`)
	repoPattern    = regexp.MustCompile(`^[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*$`)
	tagPattern     = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)
	digestPattern  = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
	platformToken  = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,31}$`)
)

type TokenOriginError struct {
	Registry string
	Origin   string
}

func (e TokenOriginError) Error() string {
	return e.Registry + " requested token issuer " + e.Origin + ", which is outside the allowed HTTPS origins"
}

func (e TokenOriginError) Unwrap() error { return ErrTokenOrigin }

type Reference struct {
	Registry   string
	Repository string
	Selector   string
}

func ParseReference(value string) (Reference, error) {
	host, rest, ok := strings.Cut(value, "/")
	if !ok || !validAuthority(host) || (!strings.ContainsAny(host, ".:") && host != "localhost") {
		return Reference{}, ErrReference
	}
	repo, selector, pinned := strings.Cut(rest, "@")
	if pinned {
		if !ValidDigest(selector) {
			return Reference{}, ErrReference
		}
		if name, tag, ok := strings.Cut(repo, ":"); ok {
			if !tagPattern.MatchString(tag) {
				return Reference{}, ErrReference
			}
			repo = name
		}
	} else {
		split := strings.LastIndex(rest, ":")
		if split < 0 {
			return Reference{}, ErrReference
		}
		repo, selector = rest[:split], rest[split+1:]
		if !tagPattern.MatchString(selector) {
			return Reference{}, ErrReference
		}
	}
	if len(repo) > 255 || !repoPattern.MatchString(repo) {
		return Reference{}, ErrReference
	}
	return Reference{Registry: host, Repository: repo, Selector: selector}, nil
}

func validAuthority(host string) bool {
	return len(host) <= 253 && hostPattern.MatchString(host) && !strings.Contains(host, "..")
}

func (r Reference) Valid() bool {
	separator := ":"
	if ValidDigest(r.Selector) {
		separator = "@"
	}
	parsed, err := ParseReference(r.Registry + "/" + r.Repository + separator + r.Selector)
	return err == nil && parsed == r
}

func ValidDigest(value string) bool { return digestPattern.MatchString(value) }

func ParseTokenOrigin(value string) (string, error) {
	if value == "" {
		return "", nil
	}
	u, err := url.Parse(value)
	if err != nil || !validHTTPS(u) || (u.Path != "" && u.Path != "/") || u.RawQuery != "" {
		return "", ErrTokenOrigin
	}
	return u.Host, nil
}

func validHTTPS(u *url.URL) bool {
	return u.Scheme == "https" && validAuthority(u.Host) && u.User == nil && u.Fragment == "" && u.Opaque == ""
}

type Platform struct {
	OS           string `json:"os"`
	Architecture string `json:"architecture"`
	Variant      string `json:"variant,omitempty"`
}

func (p Platform) normalized() Platform {
	if p.Variant == "" {
		switch p.Architecture {
		case "arm64":
			p.Variant = "v8"
		case "amd64":
			p.Variant = "v1"
		}
	}
	return p
}

func (p Platform) valid() bool {
	return p.OS == "linux" && platformToken.MatchString(p.Architecture) &&
		(p.Variant == "" || platformToken.MatchString(p.Variant))
}

// DockerReference expands the daemon's configured image name for an operator
// to review. It does not contact the registry or discover a different tag.
func DockerReference(value string) (string, error) {
	if ValidDigest(value) {
		return "", ErrReference
	}
	host, rest, qualified := strings.Cut(value, "/")
	if !qualified || (host != "localhost" && !strings.ContainsAny(host, ".:")) {
		host, rest = "registry-1.docker.io", value
	}
	if host == "docker.io" || host == "index.docker.io" || host == "registry-1.docker.io" {
		host = "registry-1.docker.io"
		if !strings.Contains(rest, "/") {
			rest = "library/" + rest
		}
	}
	if tail := rest[strings.LastIndex(rest, "/")+1:]; !strings.ContainsAny(tail, ":@") {
		rest += ":latest"
	}
	result := host + "/" + rest
	if _, err := ParseReference(result); err != nil {
		return "", err
	}
	return result, nil
}
