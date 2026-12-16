// Copyright (c) OpenRun Authors
// SPDX-License-Identifier: Apache-2.0

//go:build agent

package agent

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/openrundev/openrun/tests/ui/testenv"
)

const (
	httpPort  = 25936
	httpsPort = 25937 // the remote MCP endpoint needs the HTTPS listener
	appPath   = "/hyper"

	firstClass  = "text-emerald-600"
	secondClass = "text-rose-700"

	turnTimeout = 15 * time.Minute
)

const firstPrompt = `Use the openrun-dev skill. The openrun CLI is on PATH and already reaches my OpenRun server.

Build a hypermedia app served at the app path /hyper, with its source in ./hyper here. Create it as a dev app with "openrun app push --create".

Use the hybrid structure from the skill's authoring reference:
- A Python Flask backend in a container (Containerfile, app.py, requirements.txt), proxied under /api. GET /api/items returns an HTML fragment (not JSON): one <li> per item, with the items "alpha-item" and "beta-item".
- The UI is rendered by OpenRun from go.html templates, with style=ace.style("tailwindcss") and no custom JavaScript. The page at / has <h1 id="title" class="text-3xl font-bold text-emerald-600">Hyper Items</h1> and a <ul> which loads the fragment from the backend with htmx on page load.

You have my approval for the proxy.in and container.in permissions this needs: pass --approve when the push asks for them.

Push until the push reports "Reload ok", then stop. If a push fails, read the error, fix the source and push again.`

const secondPrompt = `Continue with the app at /hyper (source in ./hyper).

1. In the page template change the title's color class from text-emerald-600 to text-rose-700. Keep id="title" and the other classes.
2. Make GET /api/items also return a third item, "gamma-item".

Push until the push reports "Reload ok", then stop.`

// TestDevPushHypermediaApp has opencode, with the openrun-dev skill, build
// a hybrid app on a dev server: a Flask backend in a container which
// answers with HTML fragments, and a Starlark/go.html UI styled with
// Tailwind. A second turn changes the page's Tailwind classes. The test
// checks what the server serves after each turn, in particular that the
// generated stylesheet follows the class change and reaches the local
// source dir.
//
// Environment:
//
//	OPENRUN_TEST_OPENCODE     opencode binary (default: opencode on PATH)
//	OPENRUN_TEST_AGENT_MODEL  provider/model for opencode (default: its own default)
//	OPENRUN_TEST_SKILL_DIR    the openrun-dev skill folder
//	                          (default: ../skills/skills/openrun-dev next to the repo)
//	OPENRUN_TEST_CONTAINER    container command (default: docker, then podman)
//	OPENRUN_TEST_KEEP         keep the server home and the agent's project dir
func TestDevPushHypermediaApp(t *testing.T) {
	opencode := lookTool(t, "OPENRUN_TEST_OPENCODE", "opencode")
	containerCommand := lookTool(t, "OPENRUN_TEST_CONTAINER", "docker", "podman")
	if _, err := exec.LookPath("tailwindcss"); err != nil {
		t.Skip("tailwindcss is not on PATH")
	}
	skillDir := os.Getenv("OPENRUN_TEST_SKILL_DIR")
	if skillDir == "" {
		skillDir = filepath.Join(filepath.Dir(testenv.RepoRoot()), "skills", "skills", "openrun-dev")
	}
	if _, err := os.Stat(filepath.Join(skillDir, "SKILL.md")); err != nil {
		t.Skipf("openrun-dev skill not found at %s, set OPENRUN_TEST_SKILL_DIR", skillDir)
	}

	env, err := testenv.Start(httpPort, testenv.Options{
		HTTPSPort:        httpsPort,
		ContainerCommand: filepath.Base(containerCommand),
		SecurityExtra:    `app_default_auth_type = "none"`,
		ExtraConfig: `[api.mcp]
enable = true
auth = ["admin"]
`,
	})
	if err != nil {
		t.Fatalf("starting server: %v", err)
	}
	defer env.Stop()
	defer func() {
		if out, err := env.CLI("app", "delete", appPath); err != nil {
			t.Logf("deleting %s: %v\n%s", appPath, err, out)
		}
	}()

	project := agentProject(t, env, skillDir)
	sourceDir := filepath.Join(project, "hyper")
	baseURL := fmt.Sprintf("http://127.0.0.1:%d%s", httpPort, appPath)
	styleURL := baseURL + "/static/gen/css/style.css"
	localStyle := filepath.Join(sourceDir, "static", "gen", "css", "style.css")

	runAgent(t, env, opencode, project, false, firstPrompt)
	waitForBody(t, baseURL+"/", 2*time.Minute, firstClass, "Hyper Items")
	waitForBody(t, baseURL+"/api/items", 2*time.Minute, "alpha-item", "beta-item")
	waitForBody(t, styleURL, time.Minute, firstClass)
	status := cli(t, env, "app", "dev-status", appPath)
	if !strings.Contains(status, "Reload ok") {
		t.Fatalf("dev status after the first turn:\n%s", status)
	}

	runAgent(t, env, opencode, project, true, secondPrompt)
	waitForBody(t, baseURL+"/", 2*time.Minute, secondClass)
	waitForBody(t, baseURL+"/api/items", 2*time.Minute, "gamma-item")
	// The stylesheet is rebuilt by the tailwind watcher after the reload
	// which the push waited for
	waitForBody(t, styleURL, time.Minute, secondClass)

	// The rebuilt stylesheet reaches the local source dir with a push, at
	// the latest the one after the push which caused the rebuild
	push := cli(t, env, "app", "push", sourceDir, appPath)
	local, err := os.ReadFile(localStyle)
	if err != nil {
		t.Fatalf("generated stylesheet was not synced to the source dir: %v\npush output:\n%s", err, push)
	}
	if !strings.Contains(string(local), secondClass) {
		t.Errorf("local stylesheet does not have %s\npush output:\n%s", secondClass, push)
	}
	// With the stylesheet in the checkout, the source is in sync
	if out := cli(t, env, "app", "push", "--dry-run", sourceDir, appPath); !strings.Contains(out, "Upload: 0") ||
		!strings.Contains(out, "Delete on the server: 0") {
		t.Errorf("source not in sync after the stylesheet download:\n%s", out)
	}
}

// lookTool returns the binary named by the env var, else the first of the
// names found on PATH. The test is skipped when there is none
func lookTool(t *testing.T, envVar string, names ...string) string {
	t.Helper()
	if value := os.Getenv(envVar); value != "" {
		path, err := exec.LookPath(value)
		if err != nil {
			t.Fatalf("%s: %v", envVar, err)
		}
		return path
	}
	for _, name := range names {
		if path, err := exec.LookPath(name); err == nil {
			return path
		}
	}
	t.Skipf("%s not found on PATH, set %s", strings.Join(names, "/"), envVar)
	return ""
}

// agentProject creates the directory the agent works in: the skill, an
// opencode config which allows edits and shell commands and connects the
// server's management MCP endpoint, and the openrun binary under bin
func agentProject(t *testing.T, env *testenv.Env, skillDir string) string {
	t.Helper()
	project, err := os.MkdirTemp("", "openrun-agent-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if os.Getenv("OPENRUN_TEST_KEEP") == "" {
			os.RemoveAll(project) //nolint:errcheck
		} else {
			fmt.Println("keeping agent project:", project)
		}
	})
	// Without a symlink in the path: opencode and the CLI see the same dir
	if project, err = filepath.EvalSymlinks(project); err != nil {
		t.Fatal(err)
	}
	if err := os.CopyFS(filepath.Join(project, ".opencode", "skills", "openrun-dev"), os.DirFS(skillDir)); err != nil {
		t.Fatalf("copying skill: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(project, "bin"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(env.BinPath, filepath.Join(project, "bin", "openrun")); err != nil {
		t.Fatal(err)
	}
	basic := base64.StdEncoding.EncodeToString([]byte("admin:" + testenv.AdminPass))
	config := fmt.Sprintf(`{
  "$schema": "https://opencode.ai/config.json",
  "share": "disabled",
  "autoupdate": false,
  "permission": {"edit": "allow", "bash": "allow", "webfetch": "deny"},
  "mcp": {
    "openrun": {
      "type": "remote",
      "url": "https://localhost:%d/_openrun/mcp",
      "headers": {"Authorization": "Basic %s"},
      "enabled": true
    }
  }
}
`, httpsPort, basic)
	if err := os.WriteFile(filepath.Join(project, "opencode.json"), []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	// opencode takes the enclosing git repo as the project
	if out, err := exec.Command("git", "init", "-q", project).CombinedOutput(); err != nil {
		t.Fatalf("git init: %v\n%s", err, out)
	}
	return project
}

// runAgent runs one opencode turn in the project dir and logs its output
func runAgent(t *testing.T, env *testenv.Env, opencode, project string, resume bool, prompt string) {
	t.Helper()
	args := []string{"run", "--dir", project}
	if resume {
		args = append(args, "--continue")
	}
	if model := os.Getenv("OPENRUN_TEST_AGENT_MODEL"); model != "" {
		args = append(args, "--model", model)
	}
	args = append(args, prompt)

	ctx, cancel := context.WithTimeout(context.Background(), turnTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, opencode, args...)
	cmd.Dir = project
	cmd.Env = append(env.CLIEnv(),
		// opencode takes its directory from PWD, which exec does not set
		"PWD="+project,
		"PATH="+filepath.Join(project, "bin")+string(os.PathListSeparator)+os.Getenv("PATH"),
		// Only the skill under test: not the Claude Code skills and
		// instructions of the machine's user
		"OPENCODE_DISABLE_CLAUDE_CODE=1",
		// The test server's certificate is self signed
		"NODE_TLS_REJECT_UNAUTHORIZED=0")
	cmd.Stdin = nil
	var output bytes.Buffer
	cmd.Stdout = &output
	cmd.Stderr = &output
	cmd.WaitDelay = 10 * time.Second
	start := time.Now()
	err := cmd.Run()
	t.Logf("opencode turn (%s):\n%s", time.Since(start).Round(time.Second), output.String())
	if ctx.Err() != nil {
		t.Fatalf("opencode did not finish in %s", turnTimeout)
	}
	if err != nil {
		t.Fatalf("opencode: %v", err)
	}
}

func cli(t *testing.T, env *testenv.Env, args ...string) string {
	t.Helper()
	out, err := env.CLI(args...)
	if err != nil {
		t.Fatalf("openrun %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return out
}

// waitForBody polls the url until it answers 200 with a body which has
// every one of the wanted strings, and returns that body
func waitForBody(t *testing.T, url string, timeout time.Duration, want ...string) string {
	t.Helper()
	deadline := time.Now().Add(timeout)
	last := ""
	for {
		resp, err := http.Get(url)
		if err != nil {
			last = err.Error()
		} else {
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close() //nolint:errcheck
			last = fmt.Sprintf("status %d\n%s", resp.StatusCode, body)
			if resp.StatusCode == http.StatusOK {
				missing := ""
				for _, text := range want {
					if !strings.Contains(string(body), text) {
						missing = text
						break
					}
				}
				if missing == "" {
					return string(body)
				}
				last = fmt.Sprintf("missing %q in\n%s", missing, body)
			}
		}
		if time.Now().After(deadline) {
			if len(last) > 3000 {
				last = last[:3000] + "..."
			}
			t.Fatalf("%s did not have %v within %s: %s", url, want, timeout, last)
		}
		time.Sleep(time.Second)
	}
}
