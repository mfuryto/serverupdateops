// This fixture generator derives component evidence from the actual Go
// binaries. It runs only for private qualification.
package main

import (
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
)

type component struct {
	Type       string      `json:"type"`
	Name       string      `json:"name"`
	Version    string      `json:"version,omitempty"`
	Hashes     []hash      `json:"hashes,omitempty"`
	Components []component `json:"components,omitempty"`
}

type hash struct {
	Algorithm string `json:"alg"`
	Content   string `json:"content"`
}

func main() {
	if err := generate(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func generate(paths []string, output io.Writer) error {
	if len(paths) != 2 {
		return errors.New("provide the CLI and helper binary paths")
	}
	components := make([]component, 0, len(paths))
	for _, path := range paths {
		binary, err := inspect(path)
		if err != nil {
			return err
		}
		components = append(components, binary)
	}
	document := struct {
		Format      string      `json:"bomFormat"`
		SpecVersion string      `json:"specVersion"`
		Version     int         `json:"version"`
		Components  []component `json:"components"`
	}{"CycloneDX", "1.6", 1, components}
	return json.NewEncoder(output).Encode(document)
}

func inspect(path string) (component, error) {
	info, err := buildinfo.ReadFile(path)
	if err != nil {
		return component{}, err
	}
	file, err := os.Open(path)
	if err != nil {
		return component{}, err
	}
	defer file.Close()
	sum := sha256.New()
	if _, err := io.Copy(sum, file); err != nil {
		return component{}, err
	}
	binary := component{
		Type: "application", Name: filepath.Base(path), Version: info.Main.Version,
		Hashes:     []hash{{"SHA-256", hex.EncodeToString(sum.Sum(nil))}},
		Components: []component{{Type: "library", Name: "Go standard library", Version: info.GoVersion}},
	}
	for _, dependency := range info.Deps {
		if dependency.Replace != nil {
			dependency = dependency.Replace
		}
		binary.Components = append(binary.Components, component{Type: "library", Name: dependency.Path, Version: dependency.Version})
	}
	slices.SortFunc(binary.Components, func(a, b component) int {
		if a.Name < b.Name {
			return -1
		}
		if a.Name > b.Name {
			return 1
		}
		if a.Version < b.Version {
			return -1
		}
		if a.Version > b.Version {
			return 1
		}
		return 0
	})
	return binary, nil
}
