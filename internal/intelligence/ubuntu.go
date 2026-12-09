package intelligence

import (
	"bytes"
	"compress/bzip2"
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"strings"
)

const (
	maxOVALBytes   = 768 << 20
	maxOVALObjects = 500000
	ovalNamespace  = "http://oval.mitre.org/XMLSchema/oval-definitions-5"
	ovalLinux      = ovalNamespace + "#linux"
)

type ovalDefinition struct {
	Class string `xml:"class,attr"`
	Refs  []struct {
		Source string `xml:"source,attr"`
		ID     string `xml:"ref_id,attr"`
	} `xml:"metadata>reference"`
	Severity string       `xml:"metadata>advisory>severity"`
	Criteria ovalCriteria `xml:"criteria"`
}

type ovalCriteria struct {
	Other         []struct{}     `xml:",any"`
	Operator      string         `xml:"operator,attr"`
	Negate        string         `xml:"negate,attr"`
	Applicability string         `xml:"applicability_check,attr"`
	Children      []ovalCriteria `xml:"criteria"`
	Tests         []struct {
		Ref           string `xml:"test_ref,attr"`
		Negate        string `xml:"negate,attr"`
		Applicability string `xml:"applicability_check,attr"`
	} `xml:"criterion"`
	Extends []struct {
		Ref           string `xml:"definition_ref,attr"`
		Applicability string `xml:"applicability_check,attr"`
		Negate        string `xml:"negate,attr"`
	} `xml:"extend_definition"`
}

type ovalTest struct {
	ID        string `xml:"id,attr"`
	Check     string `xml:"check,attr"`
	Existence string `xml:"check_existence,attr"`
	Objects   []struct {
		Ref string `xml:"object_ref,attr"`
	} `xml:"object"`
	States []struct {
		Ref string `xml:"state_ref,attr"`
	} `xml:"state"`
}

type ovalObject struct {
	ID   string `xml:"id,attr"`
	Name struct {
		Value     string `xml:",chardata"`
		Var       string `xml:"var_ref,attr"`
		VarCheck  string `xml:"var_check,attr"`
		Operation string `xml:"operation,attr"`
	} `xml:"name"`
	Other []struct{} `xml:",any"`
}

type ovalState struct {
	ID      string `xml:"id,attr"`
	Version struct {
		Value     string `xml:",chardata"`
		Operation string `xml:"operation,attr"`
		DataType  string `xml:"datatype,attr"`
		Var       string `xml:"var_ref,attr"`
	} `xml:"evr"`
	Other []struct{} `xml:",any"`
}

type ovalVariable struct {
	ID       string   `xml:"id,attr"`
	DataType string   `xml:"datatype,attr"`
	Names    []string `xml:"value"`
}

type ovalReference struct {
	cve, severity string
	tests         []string
}

type ovalFeed struct {
	prefix     string
	references []ovalReference
	tests      map[string]ovalTest
	objects    map[string]ovalObject
	states     map[string]ovalState
	variables  map[string]ovalVariable
	skipped    int
}

func normalizeUbuntu(ctx context.Context, raw []byte, release string) ([]Advisory, int, error) {
	input := bytes.NewReader(raw)
	bounded := &io.LimitedReader{R: bzip2.NewReader(input), N: maxOVALBytes + 1}
	decoder := xml.NewDecoder(bounded)
	root, err := decoder.Token()
	for err == nil {
		switch root.(type) {
		case xml.ProcInst, xml.CharData, xml.Comment:
			root, err = decoder.Token()
			continue
		}
		break
	}
	header, ok := root.(xml.StartElement)
	if err != nil || !ok || header.Name != (xml.Name{Space: ovalNamespace, Local: "oval_definitions"}) {
		return nil, 0, fmt.Errorf("invalid Ubuntu OVAL document: %w", ErrVendor)
	}
	feed := ovalFeed{
		prefix: "oval:com.ubuntu." + release + ":", tests: make(map[string]ovalTest), objects: make(map[string]ovalObject),
		states: make(map[string]ovalState), variables: make(map[string]ovalVariable),
	}
	if err := feed.read(ctx, decoder, header); err != nil {
		return nil, 0, err
	}
	for {
		token, err := decoder.Token()
		if err == io.EOF && bounded.N > 0 && input.Len() == 0 {
			break
		}
		if data, ok := token.(xml.CharData); err != nil || !ok || len(bytes.TrimSpace(data)) != 0 {
			return nil, 0, fmt.Errorf("invalid Ubuntu OVAL end of document: %w", ErrVendor)
		}
	}
	return feed.advisories(ctx)
}

func (feed *ovalFeed) read(ctx context.Context, decoder *xml.Decoder, header xml.StartElement) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		token, err := decoder.Token()
		if err != nil {
			return fmt.Errorf("read Ubuntu OVAL sections: %w", ErrVendor)
		}
		switch token := token.(type) {
		case xml.EndElement:
			if token.Name == header.Name {
				return nil
			}
		case xml.StartElement:
			switch token.Name.Local {
			case "definitions", "tests", "objects", "states", "variables":
				if token.Name.Space != ovalNamespace {
					return ErrVendor
				}
				if err := feed.readSection(ctx, decoder, token); err != nil {
					return err
				}
			default:
				if decoder.Skip() != nil {
					return ErrVendor
				}
			}
		}
	}
}

func (feed *ovalFeed) readSection(ctx context.Context, decoder *xml.Decoder, section xml.StartElement) error {
	for count := 0; count <= maxOVALObjects; {
		if err := ctx.Err(); err != nil {
			return err
		}
		token, err := decoder.Token()
		if err != nil {
			return fmt.Errorf("read Ubuntu OVAL %s: %w", section.Name.Local, ErrVendor)
		}
		switch x := token.(type) {
		case xml.EndElement:
			if x.Name == section.Name {
				return nil
			}
		case xml.StartElement:
			if err := feed.readElement(decoder, section.Name.Local, x); err != nil {
				return fmt.Errorf("invalid Ubuntu OVAL %s element: %w", section.Name.Local, err)
			}
			count++
		}
	}
	return ErrVendor
}

func (feed *ovalFeed) readElement(decoder *xml.Decoder, section string, element xml.StartElement) error {
	switch {
	case section == "definitions" && element.Name == (xml.Name{Space: ovalNamespace, Local: "definition"}):
		var definition ovalDefinition
		if decoder.DecodeElement(&definition, &element) != nil {
			return ErrVendor
		}
		if definition.Class != "vulnerability" {
			return nil
		}
		var cve string
		for _, reference := range definition.Refs {
			if reference.Source == "CVE" && cveID.MatchString(reference.ID) {
				if cve != "" && cve != reference.ID {
					feed.skipped++
					return nil
				}
				cve = reference.ID
			}
		}
		tests := definition.Criteria.packageTests(feed.prefix)
		if cve == "" || len(tests) == 0 {
			feed.skipped++
			return nil
		}
		feed.references = append(feed.references, ovalReference{cve, severity(strings.ToLower(definition.Severity)), tests})
		return nil
	case section == "tests" && element.Name == (xml.Name{Space: ovalLinux, Local: "dpkginfo_test"}):
		return readOVALObject(decoder, element, feed.tests, func(value ovalTest) string { return value.ID }, feed.prefix+"tst:")
	case section == "objects" && element.Name == (xml.Name{Space: ovalLinux, Local: "dpkginfo_object"}):
		return readOVALObject(decoder, element, feed.objects, func(value ovalObject) string { return value.ID }, feed.prefix+"obj:")
	case section == "states" && element.Name == (xml.Name{Space: ovalLinux, Local: "dpkginfo_state"}):
		return readOVALObject(decoder, element, feed.states, func(value ovalState) string { return value.ID }, feed.prefix+"ste:")
	case section == "variables" && element.Name == (xml.Name{Space: ovalNamespace, Local: "constant_variable"}):
		return readOVALObject(decoder, element, feed.variables, func(value ovalVariable) string { return value.ID }, feed.prefix+"var:")
	default:
		return decoder.Skip()
	}
}

func readOVALObject[T any](decoder *xml.Decoder, element xml.StartElement, target map[string]T, id func(T) string, prefix string) error {
	var value T
	if decoder.DecodeElement(&value, &element) != nil {
		return ErrVendor
	}
	name := id(value)
	if !strings.HasPrefix(name, prefix) {
		return ErrVendor
	}
	if _, exists := target[name]; exists {
		return ErrVendor
	}
	target[name] = value
	return nil
}

// Match only a release applicability check AND one package test or an OR of
// package tests. Kernel, platform variants and other compound checks require a
// complete OVAL evaluator and are outside this normalizer's coverage.
func (criteria ovalCriteria) packageTests(prefix string) []string {
	if !ovalFalse(criteria.Negate) || !ovalFalse(criteria.Applicability) || len(criteria.Other) != 0 ||
		(criteria.Operator != "" && criteria.Operator != "AND") || len(criteria.Extends) != 1 ||
		!ovalFalse(criteria.Extends[0].Negate) || criteria.Extends[0].Applicability != "true" ||
		criteria.Extends[0].Ref != prefix+"def:100" {
		return nil
	}
	group := criteria
	switch {
	case len(criteria.Children) == 1 && len(criteria.Tests) == 0:
		group = criteria.Children[0]
		if !ovalFalse(group.Negate) || !ovalFalse(group.Applicability) || group.Operator != "OR" || len(group.Other) != 0 ||
			len(group.Extends) != 0 || len(group.Children) != 0 {
			return nil
		}
	case len(criteria.Children) == 0 && len(criteria.Tests) == 1:
	default:
		return nil
	}
	tests := make([]string, 0, len(group.Tests))
	for _, test := range group.Tests {
		if !ovalFalse(test.Negate) || !ovalFalse(test.Applicability) || !strings.HasPrefix(test.Ref, prefix+"tst:") {
			return nil
		}
		tests = append(tests, test.Ref)
	}
	return tests
}

func ovalFalse(value string) bool {
	return value == "" || value == "false" || value == "0"
}

func (feed *ovalFeed) packageTest(id string) ([]string, string, bool) {
	test, ok := feed.tests[id]
	if !ok || len(test.Objects) != 1 || len(test.States) > 1 || test.Check != "at least one" ||
		(test.Existence != "" && test.Existence != "at_least_one_exists") {
		return nil, "", false
	}
	object, ok := feed.objects[test.Objects[0].Ref]
	if !ok || len(object.Other) != 0 || (object.Name.Operation != "" && object.Name.Operation != "equals") {
		return nil, "", false
	}
	names := []string{object.Name.Value}
	if object.Name.Var != "" {
		variable, ok := feed.variables[object.Name.Var]
		if !ok || variable.DataType != "string" || object.Name.VarCheck != "at least one" || object.Name.Value != "" {
			return nil, "", false
		}
		names = variable.Names
	}
	if len(names) == 0 || len(names) > 4096 {
		return nil, "", false
	}
	for _, name := range names {
		if !sourceName.MatchString(name) {
			return nil, "", false
		}
	}
	if len(test.States) == 0 {
		return names, "", true
	}
	state, ok := feed.states[test.States[0].Ref]
	if !ok || len(state.Other) != 0 || state.Version.Operation != "less than" ||
		state.Version.DataType != "debian_evr_string" || state.Version.Var != "" || !ValidVersion(state.Version.Value) {
		return nil, "", false
	}
	return names, state.Version.Value, true
}

func (feed *ovalFeed) advisories(ctx context.Context) ([]Advisory, int, error) {
	byPackage := make(map[[2]string]Advisory)
	for _, advisory := range feed.references {
		if err := ctx.Err(); err != nil {
			return nil, 0, err
		}
		skipped := false
		for _, test := range advisory.tests {
			names, fixedVersion, ok := feed.packageTest(test)
			if !ok {
				skipped = true
				continue
			}
			for _, name := range names {
				entry := Advisory{ID: advisory.cve, BinaryPackage: name, Severity: advisory.severity, Status: "unknown"}
				if fixedVersion != "" {
					entry.Status, entry.FixedVersion = "fixed", fixedVersion
				}
				key := [2]string{entry.ID, name}
				if existing, ok := byPackage[key]; ok && existing != entry {
					entry.Status, entry.FixedVersion = "unknown", ""
					if entry.Severity != existing.Severity {
						entry.Severity = "unknown"
					}
				}
				byPackage[key] = entry
				if len(byPackage) > maxVendorAdvisories {
					return nil, 0, ErrVendor
				}
			}
		}
		if skipped {
			feed.skipped++
		}
	}
	entries := make([]Advisory, 0, len(byPackage))
	for _, entry := range byPackage {
		entries = append(entries, entry)
	}
	if len(entries) == 0 {
		return nil, 0, ErrScope
	}
	return entries, feed.skipped, nil
}
