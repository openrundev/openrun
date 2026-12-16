// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

package dev

import (
	"cmp"
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/openrundev/openrun/internal/app/appfs"
	"github.com/openrundev/openrun/internal/app/apptype"
	"github.com/openrundev/openrun/internal/system"
	"github.com/openrundev/openrun/internal/types"
	"go.starlark.net/starlark"
	"go.starlark.net/starlarkstruct"
)

const (
	STYLE_FILE_PATH = "static/gen/css/style.css"

	// The standalone tailwindcss v4 CLI does not bundle daisyui; @plugin "daisyui"
	// is resolved through node_modules, walking up from the input.css directory.
	// To avoid requiring any node_modules setup, the prebundled daisyui plugin is
	// downloaded next to the generated input.css and referenced by relative path.
	// The download urls are configured with daisyui_url and daisyui_theme_url in
	// the [system] server config.
	DAISYUI_MODULE_REF       = "daisyui"       // node_modules based plugin reference
	DAISYUI_THEME_MODULE_REF = "daisyui/theme" // node_modules based theme plugin reference
)

// DaisyUIPluginFile is the work dir file name for the prebundled daisyui
// plugin downloaded from url. The name includes a hash of the url so that a
// url (version) change triggers a fresh download.
func DaisyUIPluginFile(url string) string {
	return pluginFileName("daisyui", url)
}

// DaisyUIThemePluginFile is the work dir file name for the prebundled daisyui
// theme plugin (used for custom themes) downloaded from url.
func DaisyUIThemePluginFile(url string) string {
	return pluginFileName("daisyui-theme", url)
}

func pluginFileName(prefix, url string) string {
	hash := sha256.Sum256([]byte(url))
	return fmt.Sprintf("%s-%x.js", prefix, hash[:4])
}

const (
	TailwindCSS types.StyleType = "tailwindcss"
	DaisyUI     types.StyleType = "daisyui"
	Other       types.StyleType = "other"
	None        types.StyleType = ""
)

// AppStyle is the style related configuration and state for an app. It is created
// when the App is loaded. It keeps track of the watcher process required to rebuild the
// CSS file when the tailwind/daisy config changes. The reload mutex lock in App is used to
// ensure only one call to the watcher is done at a time, no locking is implemented in AppStyle
// CustomTheme is a daisyui custom theme: the theme name and its CSS
// properties (color-scheme, --color-* etc), in declaration order
type CustomTheme struct {
	Name  string
	Props [][2]string
}

type AppStyle struct {
	appId          types.AppId
	library        types.StyleType
	themes         []string
	customThemes   []CustomTheme
	libraryUrl     string
	DisableWatcher bool
	// watcherMu guards watcher/watcherState/watcherStdout: besides the
	// (reload-mutex serialized) Start/StopWatcher calls, the async exit
	// handler goroutine clears them when the watcher process dies
	watcherMu             sync.Mutex
	watcher               *exec.Cmd
	watcherState          *WatcherState
	watcherStdout         *os.File
	Light                 string
	Dark                  string
	daisyUIPluginRef      string // plugin reference to use in the generated input.css
	daisyUIThemePluginRef string // theme plugin reference for custom themes
}

// WatcherState is the state of the watcher process as of when it was last started.
type WatcherState struct {
	library           types.StyleType
	templateLocations []string
}

// Init initializes the AppStyle object from the app definition
func (s *AppStyle) Init(appId types.AppId, appDef *starlarkstruct.Struct) error {
	var ok bool
	var err error

	s.appId = appId

	var styleAttr starlark.Value
	if styleAttr, err = appDef.Attr("style"); err != nil {
		// No style defined
		s.library = None
		s.libraryUrl = ""
		s.DisableWatcher = true
		return nil
	}

	var styleDef *starlarkstruct.Struct
	if styleDef, ok = styleAttr.(*starlarkstruct.Struct); !ok {
		return fmt.Errorf("style attr is not a struct")
	}

	var library string
	var themes []string
	var disableWatcher bool
	if library, err = apptype.GetStringAttr(styleDef, "library"); err != nil {
		return err
	}
	if s.Light, err = apptype.GetStringAttr(styleDef, "light"); err != nil {
		return err
	}
	if s.Dark, err = apptype.GetStringAttr(styleDef, "dark"); err != nil {
		return err
	}
	if themes, err = apptype.GetListStringAttr(styleDef, "themes", true); err != nil {
		return err
	}
	if disableWatcher, err = apptype.GetBoolAttr(styleDef, "disable_watcher"); err != nil {
		return err
	}
	if s.customThemes, err = getCustomThemes(styleDef); err != nil {
		return err
	}
	themes = append(themes, s.Light, s.Dark)
	slices.Sort(themes)
	themes = slices.Compact(themes)
	for _, theme := range themes {
		if err := checkTailwindValue("style theme", theme); err != nil {
			return err
		}
	}
	s.DisableWatcher = disableWatcher

	libType := strings.ToLower(library)
	s.themes = themes
	switch libType {
	case string(None):
		s.library = None
		s.libraryUrl = ""
	case string(TailwindCSS):
		s.library = TailwindCSS
		s.libraryUrl = ""
	case string(DaisyUI):
		s.library = DaisyUI
		s.libraryUrl = ""
	default:
		if strings.HasPrefix(libType, "http://") || strings.HasPrefix(libType, "https://") {
			s.libraryUrl = libType
			s.library = Other
		} else {
			return fmt.Errorf("invalid style library config : %s", libType)
		}
	}

	return nil
}

// tailwindUnsafeChars are refused in the app supplied values written into
// the generated tailwind input.css and tailwind.config.js (theme names,
// custom theme properties, template locations): each could close the quoted
// string, block or declaration the value is written into, and inject a
// directive like @import or @plugin which makes the tailwind CLI read or run
// arbitrary files
const tailwindUnsafeChars = "{};@\"'\\\n\r"

// checkTailwindValue refuses a value containing a tailwindUnsafeChars char
func checkTailwindValue(what, value string) error {
	if strings.ContainsAny(value, tailwindUnsafeChars) {
		return fmt.Errorf("invalid %s %q: cannot contain { } ; @ \" ' \\ or newlines", what, value)
	}
	return nil
}

// getCustomThemes reads the custom_themes style attribute: a dict of theme
// name to a dict of CSS properties. Declaration order is preserved so the
// generated input.css is stable across reloads.
func getCustomThemes(styleDef *starlarkstruct.Struct) ([]CustomTheme, error) {
	customAttr, err := styleDef.Attr("custom_themes")
	if err != nil || customAttr == nil {
		return nil, nil // custom_themes not defined
	}

	customDict, ok := customAttr.(*starlark.Dict)
	if !ok {
		return nil, fmt.Errorf("custom_themes must be a dict of theme name to theme properties")
	}

	customThemes := make([]CustomTheme, 0, customDict.Len())
	for _, item := range customDict.Items() {
		name, ok := item[0].(starlark.String)
		if !ok || name.GoString() == "" {
			return nil, fmt.Errorf("custom_themes keys must be non-empty theme name strings")
		}

		propsDict, ok := item[1].(*starlark.Dict)
		if !ok {
			return nil, fmt.Errorf("custom theme %s must be a dict of CSS properties", name.GoString())
		}

		if err := checkTailwindValue("custom theme name", name.GoString()); err != nil {
			return nil, err
		}
		theme := CustomTheme{Name: name.GoString(), Props: make([][2]string, 0, propsDict.Len())}
		for _, prop := range propsDict.Items() {
			propName, ok := prop[0].(starlark.String)
			if !ok || propName.GoString() == "" {
				return nil, fmt.Errorf("custom theme %s property names must be non-empty strings", theme.Name)
			}
			propValue, ok := prop[1].(starlark.String)
			if !ok {
				return nil, fmt.Errorf("custom theme %s property %s value must be a string", theme.Name, propName.GoString())
			}
			if err := checkTailwindValue("custom theme "+theme.Name+" property name", propName.GoString()); err != nil {
				return nil, err
			}
			if err := checkTailwindValue("custom theme "+theme.Name+" property "+propName.GoString()+" value",
				propValue.GoString()); err != nil {
				return nil, err
			}
			theme.Props = append(theme.Props, [2]string{propName.GoString(), propValue.GoString()})
		}
		customThemes = append(customThemes, theme)
	}

	return customThemes, nil
}

// Setup sets up the style library for the app. This is called when the app is reloaded.
func (s *AppStyle) Setup(dev *AppDev) error {
	switch s.library {
	case None:
		// Empty out the style.css file
		return dev.sourceFS.Write(STYLE_FILE_PATH, []byte(""))
	case TailwindCSS:
		fallthrough
	case DaisyUI:
		if s.library == DaisyUI {
			if tailwindVersion(dev.systemConfig) == types.TailwindVersionLegacy {
				if len(s.customThemes) > 0 {
					return fmt.Errorf("custom_themes require tailwind_version %d", types.TailwindVersionCurrent)
				}
			} else {
				url := dev.systemConfig.DaisyUIURL
				s.daisyUIPluginRef = s.resolvePluginFile(dev, DaisyUIPluginFile(url), url, DAISYUI_MODULE_REF)
				if len(s.customThemes) > 0 {
					themeUrl := dev.systemConfig.DaisyUIThemeURL
					s.daisyUIThemePluginRef = s.resolvePluginFile(dev, DaisyUIThemePluginFile(themeUrl), themeUrl, DAISYUI_THEME_MODULE_REF)
				}
			}
		}
		// Generate the tailwind/daisyui config files
		return s.setupTailwindConfig(dev.Config.Routing.TemplateLocations, dev.sourceFS, dev.workFS, tailwindVersion(dev.systemConfig))
	case Other:
		// Download style.css from url
		return dev.downloadFile(s.libraryUrl, dev.sourceFS, STYLE_FILE_PATH)
	default:
		return fmt.Errorf("invalid style library type : %s", s.library)
	}
}

const (
	// TODO: allow custom config file to be specified
	TAILWIND_CONFIG_FILE     = "tailwind.config.js"
	TAILWIND_CONFIG_CONTENTS = `
	module.exports = {
		content: [%s],
		theme: {
		  extend: {},
		},
	  
		plugins: [
		  %s
		],
		%s
	}`

	TAILWIND_INPUT_LEGACY_CONTENTS = `
	@tailwind base;
	@tailwind components;
	@tailwind utilities;
	`

	TAILWIND_INPUT_CONTENTS = `
	@import "tailwindcss" source(none);
	%s
	%s
	`
)

func tailwindVersion(systemConfig *types.SystemConfig) int {
	if systemConfig == nil || systemConfig.TailwindVersion == 0 {
		return types.TailwindVersionDefault
	}
	return systemConfig.TailwindVersion
}

func (s *AppStyle) setupTailwindConfig(templateLocations []string, sourceFS *appfs.WritableSourceFs, workFS *appfs.WorkFs, twVersion int) error {
	configPath := fmt.Sprintf("style/%s", TAILWIND_CONFIG_FILE)
	inputPath := fmt.Sprintf("style/%s", "input.css")

	// The generated css covers the APP's templates only. The embedded
	// action templates are not scanned: the action chrome is styled by the
	// embedded fallback stylesheet, which the action pages always load and
	// which ships in sync with the templates (see
	// docs/designs/actions-css-layering.md)
	for _, loc := range templateLocations {
		if err := checkTailwindValue("template location", loc); err != nil {
			return err
		}
	}
	// The watcher is given the real path of the source dir. With a symlink
	// in the path (/tmp and /var on macOS) the tailwind watcher builds once
	// but does not match later file events to its sources, so edits to the
	// templates never reach the stylesheet
	sourceRoot := sourceFS.Root
	if resolved, err := filepath.EvalSymlinks(sourceRoot); err == nil {
		sourceRoot = filepath.ToSlash(resolved)
	}
	var buf strings.Builder
	templateLocations = append(templateLocations, "base_templates/*.go.html")
	// Add the template locations to the input list
	for i, loc := range templateLocations {
		if i > 0 {
			buf.WriteString(", ")
		}
		fmt.Fprintf(&buf, "'%s'", path.Join(sourceRoot, loc))
	}

	buf.WriteString(", ")
	fmt.Fprintf(&buf, "'%s'", path.Join(sourceRoot, "static", "*.js"))

	var inputContents string
	if twVersion == types.TailwindVersionLegacy {
		daisyPlugin := ""
		daisyThemes := ""
		if s.library == DaisyUI {
			daisyPlugin = `require("daisyui")`
			daisyThemes = s.legacyDaisyThemes()
		}

		configContents := fmt.Sprintf(TAILWIND_CONFIG_CONTENTS, buf.String(), daisyPlugin, daisyThemes)
		if err := workFS.Write(configPath, []byte(configContents)); err != nil {
			return fmt.Errorf("error writing tailwind config file : %s", err)
		}
		inputContents = TAILWIND_INPUT_LEGACY_CONTENTS
	} else {
		inputContents = fmt.Sprintf(TAILWIND_INPUT_CONTENTS, sourceDirectives(buf.String()), s.daisyUIPlugin())
	}

	if err := workFS.Write(inputPath, []byte(inputContents)); err != nil {
		return fmt.Errorf("error writing tailwind input file : %s", err)
	}

	return nil
}

func (s *AppStyle) legacyDaisyThemes() string {
	if len(s.themes) == 0 {
		return ""
	}

	quotedThemes := strings.Builder{}
	for i, theme := range s.themes {
		if i > 0 {
			quotedThemes.WriteString(", ")
		}
		fmt.Fprintf(&quotedThemes, "\"%s\"", theme)
	}

	return fmt.Sprintf("  daisyui: { themes: [%s], },", quotedThemes.String())
}

// resolvePluginFile returns the plugin reference to use in the generated
// input.css. When a tailwind CLI is configured, the prebundled plugin file is
// downloaded into the app work dir, next to input.css (cached across
// restarts), so that the standalone tailwindcss CLI works without requiring
// node_modules. Falls back to the node_modules based reference if the
// download fails.
func (s *AppStyle) resolvePluginFile(dev *AppDev, fileName, url, moduleRef string) string {
	if strings.TrimSpace(dev.systemConfig.TailwindCSSCommand) == "" || url == "" {
		// No watcher will run (or no download url is configured); keep the
		// node_modules based reference for externally run tailwind builds
		return moduleRef
	}

	localRef := "./" + fileName
	filePath := path.Join("style", fileName)
	if fi, err := dev.workFS.Stat(filePath); err == nil && fi.Size() > 0 {
		return localRef
	}

	if err := dev.downloadWorkFile(url, filePath); err != nil {
		dev.Warn().Err(err).Msgf("Error downloading daisyui plugin from %s, falling back to node_modules resolution", url)
		return moduleRef
	}
	return localRef
}

func (s *AppStyle) daisyUIPlugin() string {
	if s.library != DaisyUI {
		return ""
	}

	customNames := map[string]bool{}
	for _, theme := range s.customThemes {
		customNames[theme.Name] = true
	}

	// Custom themes are excluded from the bundled themes list, they are
	// defined through the theme plugin instead
	themes := make([]string, 0, len(s.themes))
	for _, theme := range s.themes {
		if customNames[theme] {
			continue
		}
		themeConfig := theme
		if theme == s.Light {
			themeConfig += " --default"
		}
		if theme == s.Dark {
			themeConfig += " --prefersdark"
		}
		themes = append(themes, themeConfig)
	}

	pluginRef := cmp.Or(s.daisyUIPluginRef, DAISYUI_MODULE_REF)
	var buf strings.Builder
	if len(themes) > 0 {
		fmt.Fprintf(&buf, `@plugin "%s" {
	  themes: %s;
	}`, pluginRef, strings.Join(themes, ", "))
	} else if len(s.customThemes) > 0 {
		// Only custom themes are used, disable the bundled themes
		fmt.Fprintf(&buf, `@plugin "%s" {
	  themes: false;
	}`, pluginRef)
	} else {
		fmt.Fprintf(&buf, `@plugin "%s";`, pluginRef)
	}

	themePluginRef := cmp.Or(s.daisyUIThemePluginRef, DAISYUI_THEME_MODULE_REF)
	for _, theme := range s.customThemes {
		fmt.Fprintf(&buf, "\n\t@plugin \"%s\" {\n", themePluginRef)
		fmt.Fprintf(&buf, "\t  name: \"%s\";\n", theme.Name)
		fmt.Fprintf(&buf, "\t  default: %t;\n", theme.Name == s.Light)
		fmt.Fprintf(&buf, "\t  prefersdark: %t;\n", theme.Name == s.Dark)
		for _, prop := range theme.Props {
			fmt.Fprintf(&buf, "\t  %s: %s;\n", prop[0], prop[1])
		}
		buf.WriteString("\t}")
	}

	return buf.String()
}

func sourceDirectives(contentList string) string {
	sources := strings.Split(contentList, ", ")
	var buf strings.Builder
	for _, source := range sources {
		source = strings.Trim(source, "'")
		fmt.Fprintf(&buf, "@source \"%s\";\n", source)
	}
	return strings.TrimSpace(buf.String())
}

// StartWatcher starts the watcher process for the app. This is called when the app is reloaded.
func (s *AppStyle) StartWatcher(dev *AppDev) error {
	switch s.library {
	case None:
		fallthrough
	case Other:
		// If config is being switched from tailwind/daisy to other/none, stop any current watcher
		return s.StopWatcher()
	case TailwindCSS:
		fallthrough
	case DaisyUI:
		if s.DisableWatcher {
			return s.StopWatcher()
		}
		return s.startTailwindWatcher(dev.Logger, dev.Config.Routing.TemplateLocations, dev.sourceFS, dev.workFS, dev.systemConfig)
	default:
		return fmt.Errorf("invalid style library type : %s", s.library)
	}
}

func (s *AppStyle) startTailwindWatcher(logger *types.Logger, templateLocations []string, sourceFS *appfs.WritableSourceFs, workFS *appfs.WorkFs, systemConfig *types.SystemConfig) error {
	tailwindCmd := strings.TrimSpace(systemConfig.TailwindCSSCommand)
	if tailwindCmd == "" {
		logger.Warn().Msg("tailwindcss command not configured, skipping tailwindcss watcher")
		return nil
	}
	// The command is the tailwindcss executable only: arguments are not
	// passed through, every flag of the watcher is generated here. A value
	// with spaces is accepted only as the path of an executable
	if strings.ContainsAny(tailwindCmd, " \t") {
		if _, err := exec.LookPath(tailwindCmd); err != nil {
			return fmt.Errorf("system.tailwindcss_command %q must be the path of the tailwindcss executable, "+
				"arguments are not supported", tailwindCmd)
		}
	}

	s.watcherMu.Lock()
	defer s.watcherMu.Unlock()

	if s.watcher != nil {
		if s.watcherState != nil && s.watcherState.library == s.library && slices.Equal(s.watcherState.templateLocations, templateLocations) {
			logger.Debug().Msg("tailwindcss watcher already running with current config, skipping watcher start")
			return nil
		}
		logger.Info().Str("library", string(s.library)).Strs("template_locations", templateLocations).
			Msg("tailwindcss watcher running with older config, stopping previous watcher")
		if err := s.stopWatcherLocked(); err != nil {
			return err
		}
	}
	s.watcherState = &WatcherState{library: s.library, templateLocations: templateLocations}

	args := []string{}

	// Since the watcher process creates the file, the unit test framework (in memory filesystem)
	// can't be used to test the watcher functionality)
	targetFile, err := ensureSourceOutputDir(sourceFS.Root, STYLE_FILE_PATH, 0700)
	if err != nil {
		return err
	}
	legacyTailwind := tailwindVersion(systemConfig) == types.TailwindVersionLegacy
	if legacyTailwind {
		args = append(args, "--watch")
		args = append(args, "-c", path.Join(workFS.Root, "style", TAILWIND_CONFIG_FILE))
	} else {
		// Plain --watch exits as soon as stdin hits EOF, killing the watcher
		// whenever the server runs detached from a terminal; =always keeps
		// it watching (tailwind CLI v3.3+/v4)
		args = append(args, "--watch=always")
	}
	args = append(args, "-i", path.Join(workFS.Root, "style", "input.css"))
	args = append(args, "-o", targetFile)
	// The output is written by the process itself, not through sourceFS
	sourceFS.RegisterGenerated(STYLE_FILE_PATH)
	logger.Info().Str("command", tailwindCmd).Strs("args", args).Msg("Starting tailwindcss watcher")

	// Setup stdin/stdout for watcher process
	if s.watcherStdout != nil {
		_ = s.watcherStdout.Close()
	}
	s.watcherStdout, err = os.Create(path.Join(workFS.Root, "tailwindcss.log"))
	if err != nil {
		return fmt.Errorf("error creating tailwindcss log file : %s", err)
	}

	// Start watcher process, wait async for it to complete
	watcher := exec.Command(tailwindCmd, args...)
	system.SetProcessGroup(watcher) // // ensure process group

	if legacyTailwind {
		// The legacy CLI has no --watch=always: it needs a stdin which stays
		// open, or the watcher exits right after the first build
		watcher.Stdin = os.Stdin
	}
	watcher.Stdout = s.watcherStdout
	watcher.Stderr = s.watcherStdout
	if err := watcher.Start(); err != nil {
		_ = s.watcherStdout.Close()
		s.watcherStdout = nil
		s.watcherState = nil
		return fmt.Errorf("error starting tailwind watcher : %s", err)
	}
	s.watcher = watcher
	// Wait on the local variable, not s.watcher, which StopWatcher can reset
	go func() {
		err := watcher.Wait()
		s.watcherMu.Lock()
		defer s.watcherMu.Unlock()
		if s.watcher != watcher {
			// StopWatcher killed this process (or a new watcher replaced
			// it); nothing to clean up
			return
		}
		// The watcher died on its own (crash, killed externally, stdin EOF
		// on legacy CLIs). Clear the state so the next app reload restarts
		// it, instead of skipping forever on the stale handle
		logger.Warn().Err(err).Str("app_id", string(s.appId)).Msg("tailwind watcher exited, restarting on next app reload")
		s.watcher = nil
		s.watcherState = nil
		if s.watcherStdout != nil {
			_ = s.watcherStdout.Close()
			s.watcherStdout = nil
		}
	}()

	return nil
}

func (s *AppStyle) StopWatcher() error {
	s.watcherMu.Lock()
	defer s.watcherMu.Unlock()
	return s.stopWatcherLocked()
}

// stopWatcherLocked kills the watcher process group; the caller must hold
// watcherMu
func (s *AppStyle) stopWatcherLocked() error {
	if s.watcher != nil && s.watcher.Process != nil {
		fmt.Println("Stopping watcher")
		if err := system.KillGroup(s.watcher.Process); err != nil {
			fmt.Printf("error killing previous watcher process : %s\n", err)
		}
		s.watcher = nil
	}
	s.watcherState = nil
	if s.watcherStdout != nil {
		_ = s.watcherStdout.Close()
		s.watcherStdout = nil
	}
	return nil
}

func (s *AppStyle) GetStyleType() types.StyleType {
	return s.library
}
