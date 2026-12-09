package registry

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

var ErrTagVersion = errors.New("automatic tag discovery needs a numeric version tag, such as 1.2.3 or v1.2")
var numericTag = regexp.MustCompile(`^(v?)(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})(?:\.(0|[1-9][0-9]{0,8}))?$`)

type Tags struct {
	Names   []string
	Limited bool
}

type TagLister interface {
	ListTags(context.Context, Reference) (Tags, error)
}

func (c Client) ListTags(ctx context.Context, ref Reference) (Tags, error) {
	if !ref.Valid() || (c.TokenOrigin != "" && !validAuthority(c.TokenOrigin)) {
		return Tags{}, ErrReference
	}
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	const pages, pageSize = 20, 100
	s := c.newSession(ref)
	result := Tags{Names: []string{}}
	last := ""
	for range pages {
		u := url.URL{Scheme: "https", Host: ref.Registry, Path: "/v2/" + ref.Repository + "/tags/list"}
		query := url.Values{"n": {strconv.Itoa(pageSize)}}
		if last != "" {
			query.Set("last", last)
		}
		u.RawQuery = query.Encode()
		body, headers, err := s.fetchWithAuth(ctx, u, "application/json")
		if err != nil {
			return Tags{}, err
		}
		var page struct {
			Name string   `json:"name"`
			Tags []string `json:"tags"`
		}
		if json.Unmarshal(body, &page) != nil || page.Name != ref.Repository || len(page.Tags) > pageSize {
			return Tags{}, ErrRegistry
		}
		// Build the next URL locally so a Link header cannot change credentials' origin or scope.
		for _, tag := range page.Tags {
			if !tagPattern.MatchString(tag) {
				return Tags{}, ErrRegistry
			}
		}
		links := headers.Values("Link")
		if last != "" || len(links) > 0 {
			for _, tag := range page.Tags {
				if tag <= last {
					return Tags{}, ErrRegistry
				}
				last = tag
			}
		}
		result.Names = append(result.Names, page.Tags...)
		if len(links) == 0 {
			return result, nil
		}
		if len(page.Tags) == 0 {
			return Tags{}, ErrRegistry
		}
	}
	result.Limited = true
	return result, nil
}

type stableTag struct {
	name, prefix        string
	major, minor, patch int
	patchPresent        bool
}

func parseStableTag(s string) (stableTag, bool) {
	parts := numericTag.FindStringSubmatch(s)
	if parts == nil {
		return stableTag{}, false
	}
	major, _ := strconv.Atoi(parts[2])
	minor, _ := strconv.Atoi(parts[3])
	patch, _ := strconv.Atoi(parts[4])
	return stableTag{s, parts[1], major, minor, patch, parts[4] != ""}, true
}

func LatestCompatibleTags(current string, available []string) ([]string, error) {
	baseline, ok := parseStableTag(current)
	if !ok {
		return nil, ErrTagVersion
	}
	updates := []stableTag{}
	for _, name := range available {
		tag, ok := parseStableTag(name)
		if ok && tag.prefix == baseline.prefix && tag.major == baseline.major && tag.patchPresent == baseline.patchPresent &&
			(tag.minor > baseline.minor || (tag.minor == baseline.minor && tag.patch > baseline.patch)) {
			updates = append(updates, tag)
		}
	}
	slices.SortFunc(updates, func(a, b stableTag) int {
		if a.minor != b.minor {
			return b.minor - a.minor
		}
		return b.patch - a.patch
	})
	result := make([]string, 0, len(updates))
	for _, tag := range updates {
		if len(result) == 0 || result[len(result)-1] != tag.name {
			result = append(result, tag.name)
		}
	}
	return result, nil
}

func (r Reference) String() string {
	separator := ":"
	if strings.HasPrefix(r.Selector, "sha256:") {
		separator = "@"
	}
	return r.Registry + "/" + r.Repository + separator + r.Selector
}
