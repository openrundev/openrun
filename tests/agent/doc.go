// Copyright (c) OpenRun Authors
// SPDX-License-Identifier: Apache-2.0

// Package agent holds the end to end tests which drive a coding agent
// harness (opencode) against a real server built from the working tree.
// They call a model, take minutes and are not deterministic, so they are
// behind the "agent" build tag and run only through "make testagent".
package agent
