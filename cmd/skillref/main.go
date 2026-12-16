// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

// Command skillref prints the app authoring reference of the openrun-dev
// skill, generated from the app builder's prompt text. The skill lives in
// the skills repo; refresh its copy with
//
//	go run ./cmd/skillref > ../skills/skills/openrun-dev/references/app-authoring.md
package main

import (
	"fmt"

	"github.com/openrundev/openrun/internal/builder"
)

func main() {
	fmt.Print(builder.AuthoringGuide())
}
