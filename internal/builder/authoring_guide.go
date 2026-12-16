// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

package builder

import "strings"

// AuthoringGuide returns the app authoring guidance of the builder prompt as
// a markdown document, for coding agents which build OpenRun apps outside
// the builder: the openrun-dev skill ships it as a reference file. The text
// comes from the same constants the builder prompt is composed from, so the
// two do not drift; cmd/skillref writes it out.
func AuthoringGuide() string {
	sections := []struct{ title, body string }{
		// same order as the builder prompt: the structure text refers to
		// the pure Starlark example as "above"
		{"Pure Starlark apps", starlarkGuide},
		{"Choosing the app structure", autoGuideContainers},
		{"Hybrid apps", hybridGuide},
		{"Container apps", containerGuide},
		{"OpenRun Actions", actionsGuide},
	}
	var doc strings.Builder
	doc.WriteString("# Writing OpenRun apps\n\n")
	doc.WriteString("<!-- Generated from internal/builder/prompt.go in the openrun repo by `go run ./cmd/skillref`. Do not edit. -->\n\n")
	doc.WriteString("An OpenRun app is a directory with an `app.star` file. This guide is the same\n" +
		"guidance the OpenRun app builder gives its agents; where it says \"preview\" or\n" +
		"\"scaffold\", read the dev app and the app's existing source.\n")
	for _, section := range sections {
		doc.WriteString("\n## " + section.title + "\n\n```text\n")
		doc.WriteString(strings.TrimSpace(section.body))
		doc.WriteString("\n```\n")
	}
	return doc.String()
}
