// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"maps"
	"net/http"
	"reflect"
	"sort"
	"strings"
	"time"

	"github.com/openrundev/openrun/internal/metadata"
	"github.com/openrundev/openrun/internal/rbac"
	"github.com/openrundev/openrun/internal/system"
	"github.com/openrundev/openrun/internal/types"
	"github.com/segmentio/ksuid"
)

// copyRBACConfig returns a deep copy, so draft edits never alias the live config
func copyRBACConfig(config *types.RBACConfig) (*types.RBACConfig, error) {
	data, err := json.Marshal(config)
	if err != nil {
		return nil, fmt.Errorf("error copying rbac config: %w", err)
	}
	var copied types.RBACConfig
	if err := json.Unmarshal(data, &copied); err != nil {
		return nil, fmt.Errorf("error copying rbac config: %w", err)
	}
	return &copied, nil
}

// GetRBACDynamicConfig returns the live dynamic config and the staged draft
// (nil when there is none) for the configuration UI
func (s *Server) GetRBACDynamicConfig(ctx context.Context) (*types.DynamicConfig, *types.ConfigDraft, error) {
	if err := s.enforceGlobalPerm(ctx, types.PermissionConfigRead, ""); err != nil {
		return nil, nil, err
	}
	config := s.GetDynamicConfig()

	draft, err := s.db.GetConfigDraft(ctx)
	if err != nil && err != metadata.ErrNoConfigDraft {
		return nil, nil, err
	}
	return &config, draft, nil
}

// UpdateRBACDraft applies one mutation to the draft config. The draft is
// created from the live config on first edit; draftVersion is the CAS token
// for edits on an existing draft (two operators editing concurrently conflict
// instead of overwriting each other). Draft edits do not touch the live
// config and are not recorded in the config history
func (s *Server) UpdateRBACDraft(ctx context.Context, draftVersion string,
	mutate func(*types.RBACConfig) error) (*types.ConfigDraft, error) {
	if err := s.enforceGlobalPerm(ctx, types.PermissionConfigUpdate, ""); err != nil {
		return nil, err
	}

	user := system.GetContextUserId(ctx)
	now := time.Now().UTC()

	draft, err := s.db.GetConfigDraft(ctx)
	if err == metadata.ErrNoConfigDraft {
		// First edit forks the draft from the live config
		live := s.GetDynamicConfig()
		rbacCopy, err := copyRBACConfig(&live.RBAC)
		if err != nil {
			return nil, err
		}
		draft = &types.ConfigDraft{
			RBAC:        *rbacCopy,
			BaseVersion: live.VersionId,
			CreatedBy:   user,
			CreateTime:  now,
		}
	} else if err != nil {
		return nil, err
	} else if draft.DraftVersion != draftVersion {
		return nil, fmt.Errorf("draft was updated by %s since you loaded it, reload and retry", draft.UpdatedBy)
	}

	// Early feedback for the console: an edit which changes who holds admin
	// needs admin:manage. The publish path re-checks the whole draft against
	// the live config, which is the authoritative check
	before := rbac.ComputeAdminSurface(&draft.RBAC)
	if err := mutate(&draft.RBAC); err != nil {
		return nil, err
	}
	if err := s.enforceAdminSurfaceChange(ctx, before, rbac.ComputeAdminSurface(&draft.RBAC)); err != nil {
		return nil, err
	}

	draft.DraftVersion = "draft_" + ksuid.New().String()
	draft.UpdatedBy = user
	draft.UpdateTime = now
	if err := s.db.SetConfigDraft(ctx, draft); err != nil {
		return nil, err
	}
	return draft, nil
}

// copyDynamicConfig returns a deep copy of the dynamic config, so entry edits
// never alias the live config
func copyDynamicConfig(config *types.DynamicConfig) (*types.DynamicConfig, error) {
	data, err := json.Marshal(config)
	if err != nil {
		return nil, fmt.Errorf("error copying dynamic config: %w", err)
	}
	var copied types.DynamicConfig
	if err := json.Unmarshal(data, &copied); err != nil {
		return nil, fmt.Errorf("error copying dynamic config: %w", err)
	}
	return &copied, nil
}

// ConfigEntry is one named config entry (static from openrun.toml or dynamic)
// as returned by the config read APIs. Values are redacted
type ConfigEntry struct {
	Name       string         `json:"name"`
	Values     map[string]any `json:"values"`
	Source     string         `json:"source"`     // "static" or "dynamic"
	Overridden bool           `json:"overridden"` // static entry shadowed by a dynamic entry of the same name
}

// GetConfigEntries returns the static and dynamic entries for the requested
// config sections (all dynamically settable sections when empty). Secret
// field values are redacted
// GetConfigResponse returns the dynamic config document. Requires
// config:read; enforcement lives here so every front end traverses it
func (s *Server) GetConfigResponse(ctx context.Context) (*types.ConfigResponse, error) {
	if err := s.enforceGlobalPerm(ctx, types.PermissionConfigRead, ""); err != nil {
		return nil, err
	}
	config := s.GetDynamicConfig()
	if s.rbacManager.APIEnforced(ctx) {
		redacted, err := redactedDynamicConfig(&config)
		if err != nil {
			return nil, err
		}
		config = *redacted
	}
	return &types.ConfigResponse{DynamicConfig: config}, nil
}

// redactedDynamicConfig applies the config read API's credential redaction
// without modifying the live config or a stored history snapshot.
func redactedDynamicConfig(config *types.DynamicConfig) (*types.DynamicConfig, error) {
	redacted, err := copyDynamicConfig(config)
	if err != nil {
		return nil, err
	}
	for section, entries := range redacted.Entries {
		for name, values := range entries {
			redacted.Entries[section][name] = redactEntryValues(values)
		}
	}
	for section, values := range redacted.Settings {
		redacted.Settings[section] = redactEntryValues(values)
	}
	return redacted, nil
}

// restoreRedactedConfigFields preserves only secret fields marked by config
// read APIs. Nonsecret fields can contain the literal placeholder string.
func restoreRedactedConfigFields(values, previous map[string]any, location string) error {
	for key, value := range values {
		restored, err := restoreRedactedConfigValue(key, value, previous[key], location+"."+key)
		if err != nil {
			return err
		}
		values[key] = restored
	}
	return nil
}

// restoreRedactedConfigValue returns value with redaction placeholders in
// secret fields replaced by the stored previous value, recursing into nested
// maps and lists (list items are matched by position). The result never
// aliases the caller's maps
func restoreRedactedConfigValue(key string, value, previous any, location string) (any, error) {
	switch value := normalizeConfigValue(value).(type) {
	case string:
		if value == RedactedValue && isSecretConfigField(key) {
			if previous == nil {
				return nil, fmt.Errorf("%s has no stored value to keep, provide a value", location)
			}
			return previous, nil
		}
		return value, nil
	case map[string]any:
		out := maps.Clone(value)
		old, _ := normalizeConfigValue(previous).(map[string]any)
		for nestedKey, item := range out {
			restored, err := restoreRedactedConfigValue(nestedConfigKey(key, nestedKey), item, old[nestedKey], location+"."+nestedKey)
			if err != nil {
				return nil, err
			}
			out[nestedKey] = restored
		}
		return out, nil
	case []any:
		old, _ := normalizeConfigValue(previous).([]any)
		out := make([]any, len(value))
		for i, item := range value {
			var prev any
			if i < len(old) {
				prev = old[i]
			}
			restored, err := restoreRedactedConfigValue(key, item, prev, fmt.Sprintf("%s[%d]", location, i))
			if err != nil {
				return nil, err
			}
			out[i] = restored
		}
		return out, nil
	default:
		return value, nil
	}
}

// restoreRedactedConfigValues resolves placeholders against the version-checked
// live document for a full config read/edit/write round trip.
func restoreRedactedConfigValues(candidate, current *types.DynamicConfig) error {
	for section, entries := range candidate.Entries {
		for name, values := range entries {
			if err := restoreRedactedConfigFields(values, current.Entries[section][name], section+"."+name); err != nil {
				return err
			}
		}
	}
	for section, values := range candidate.Settings {
		if err := restoreRedactedConfigFields(values, current.Settings[section], section); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) GetConfigEntries(ctx context.Context, sections []string) (map[string][]ConfigEntry, error) {
	if err := s.enforceGlobalPerm(ctx, types.PermissionConfigRead, ""); err != nil {
		return nil, err
	}
	if len(sections) == 0 {
		sections = listConfigSections()
	}

	config := s.GetDynamicConfig()
	ret := map[string][]ConfigEntry{}
	staticVal := reflect.ValueOf(s.staticConfig).Elem()
	structType := staticVal.Type()
	for _, section := range sections {
		if _, ok := configSectionType(section); !ok {
			return nil, fmt.Errorf("unknown config section %q, valid sections are: %s",
				section, strings.Join(listConfigSections(), ", "))
		}

		entries := []ConfigEntry{}
		dynamic := config.Entries[section]
		for i := range structType.NumField() {
			tag := strings.Split(structType.Field(i).Tag.Get("toml"), ",")[0]
			if tag != section {
				continue
			}
			iter := staticVal.Field(i).MapRange()
			for iter.Next() {
				values, err := structEntryValues(iter.Value().Interface())
				if err != nil {
					return nil, err
				}
				_, overridden := dynamic[iter.Key().String()]
				entries = append(entries, ConfigEntry{
					Name:       iter.Key().String(),
					Values:     redactEntryValues(values),
					Source:     "static",
					Overridden: overridden,
				})
			}
		}
		for name, values := range dynamic {
			entries = append(entries, ConfigEntry{
				Name:   name,
				Values: redactEntryValues(values),
				Source: "dynamic",
			})
		}
		sort.Slice(entries, func(i, j int) bool {
			if entries[i].Name != entries[j].Name {
				return entries[i].Name < entries[j].Name
			}
			return entries[i].Source < entries[j].Source // dynamic before static
		})
		ret[section] = entries
	}
	return ret, nil
}

// SetConfigEntry creates or replaces one dynamic config entry. Unlike RBAC
// changes, entry updates are not staged: the update is validated against the
// config schema, written as a new config version and takes effect
// immediately. versionId is the CAS token (the live version the caller saw);
// empty means last-writer-wins. Secret fields submitted with the redaction
// placeholder keep their stored value
func (s *Server) SetConfigEntry(ctx context.Context, section, name string, values map[string]any, versionId string) (*types.DynamicConfig, error) {
	if err := s.enforceGlobalPerm(ctx, types.PermissionConfigUpdate, ""); err != nil {
		return nil, err
	}

	current := s.GetDynamicConfig()
	config, err := copyDynamicConfig(&current)
	if err != nil {
		return nil, err
	}

	existing := map[string]any{}
	if config.Entries[section] != nil && config.Entries[section][name] != nil {
		existing = config.Entries[section][name]
	}
	values = maps.Clone(values)
	if err := restoreRedactedConfigFields(values, existing, section+"."+name); err != nil {
		return nil, err
	}

	if err := validateConfigEntry(section, name, values); err != nil {
		return nil, err
	}
	if err := s.checkDynamicEntry(ctx, section, values); err != nil {
		return nil, err
	}

	if config.Entries == nil {
		config.Entries = map[string]map[string]map[string]any{}
	}
	if config.Entries[section] == nil {
		config.Entries[section] = map[string]map[string]any{}
	}
	config.Entries[section][name] = values
	if versionId != "" {
		config.VersionId = versionId
	}
	return s.UpdateDynamicConfig(ctx, config, false)
}

// checkDynamicEntry runs the dynamic entry write checks which need the
// server config or the caller's context. builder_agent entries name server
// paths: config_files are bind mounted into the agent sandbox (see
// checkBuilderAgentPaths) and the dockerfile is read from the server's disk
// (with its content echoed in build errors), so it is subject to the same
// disk access rule as an app source. A builder_git repo can be a file://
// repo on the server's disk, which publish reads and pushes to: that needs
// the caller's disk access as well
func (s *Server) checkDynamicEntry(ctx context.Context, section string, values map[string]any) error {
	switch section {
	case "builder_agent":
		if err := checkBuilderAgentPaths(values, s.staticConfig.Security.AllowedMounts); err != nil {
			return err
		}
		if dockerfile, _ := values["dockerfile"].(string); dockerfile != "" {
			if err := s.checkDiskSource(ctx, dockerfile, "builder agent dockerfile"); err != nil {
				return err
			}
		}
	case "builder_git":
		repo, _ := values["repo"].(string)
		if repo == "" {
			return nil
		}
		diskAllowed := s.diskSourceAllowed(ctx)
		if strings.Contains(repo, "{{") {
			// Resolved at merge time, past this check
			if !diskAllowed {
				return types.CreateRequestError(fmt.Sprintf("builder git repo %q cannot be a template over the remote API: "+
					"run the command on the server over the unix socket, or set security.unsafe_enable_remote_disk_read", repo), http.StatusForbidden)
			}
			return nil
		}
		_, localPath, err := builderGitRepoUrl(repo)
		if err != nil {
			return types.CreateRequestError(err.Error(), http.StatusBadRequest)
		}
		if localPath != "" && !diskAllowed {
			return types.CreateRequestError(fmt.Sprintf("builder git repo %q is a path on the server's disk, which is not allowed over the remote API: "+
				"use a remote git url, run the command on the server over the unix socket, "+
				"or set security.unsafe_enable_remote_disk_read", repo), http.StatusForbidden)
		}
	}
	return nil
}

// DeleteConfigEntry removes one dynamic config entry, immediately reverting
// to the static entry of the same name if one exists. Static entries cannot
// be deleted through the API
func (s *Server) DeleteConfigEntry(ctx context.Context, section, name string, versionId string) (*types.DynamicConfig, error) {
	if err := s.enforceGlobalPerm(ctx, types.PermissionConfigUpdate, ""); err != nil {
		return nil, err
	}

	current := s.GetDynamicConfig()
	config, err := copyDynamicConfig(&current)
	if err != nil {
		return nil, err
	}
	if config.Entries[section] == nil || config.Entries[section][name] == nil {
		return nil, fmt.Errorf("no dynamic config entry [%s.%s] (static entries cannot be deleted through the API)", section, name)
	}
	delete(config.Entries[section], name)
	if len(config.Entries[section]) == 0 {
		delete(config.Entries, section)
	}
	if versionId != "" {
		config.VersionId = versionId
	}
	return s.UpdateDynamicConfig(ctx, config, false)
}

// ConfigSectionValues holds the field values of one struct config section
// (security, system, logging, ...) for the read APIs: the static values from
// openrun.toml flattened to dotted keys, and the dynamic overrides. Secret
// values are redacted
type ConfigSectionValues struct {
	Static  map[string]any `json:"static"`
	Dynamic map[string]any `json:"dynamic"`
}

// GetConfigValues returns the static and dynamic field values for the
// requested struct config sections (all settings sections when empty)
func (s *Server) GetConfigValues(ctx context.Context, sections []string) (map[string]*ConfigSectionValues, error) {
	if err := s.enforceGlobalPerm(ctx, types.PermissionConfigRead, ""); err != nil {
		return nil, err
	}
	if len(sections) == 0 {
		sections = listConfigSettingsSections()
	}

	config := s.GetDynamicConfig()
	ret := map[string]*ConfigSectionValues{}
	staticVal := reflect.ValueOf(s.staticConfig).Elem()
	for _, section := range sections {
		if !isConfigSettingsSection(section) {
			return nil, fmt.Errorf("unknown config settings section %q, valid sections are: %s",
				section, strings.Join(listConfigSettingsSections(), ", "))
		}

		field, _ := structFieldByTag(staticVal, section)
		nested, err := structEntryValues(field.Interface())
		if err != nil {
			return nil, err
		}
		flat := map[string]any{}
		flattenConfigValues(nested, "", flat)

		values := &ConfigSectionValues{Static: redactEntryValues(flat), Dynamic: map[string]any{}}
		if dynamic := config.Settings[section]; dynamic != nil {
			values.Dynamic = redactEntryValues(dynamic)
		}
		ret[section] = values
	}
	return ret, nil
}

// SetConfigValue sets one dynamic config field (section + dotted key). Like
// entries, settings updates are not staged: the change is validated against
// the config schema, written as a new config version and takes effect
// immediately. Secret fields equal to the redaction placeholder keep the stored
// value
func (s *Server) SetConfigValue(ctx context.Context, section, key string, value any, versionId string) (*types.DynamicConfig, error) {
	if err := s.enforceGlobalPerm(ctx, types.PermissionConfigUpdate, ""); err != nil {
		return nil, err
	}

	current := s.GetDynamicConfig()
	config, err := copyDynamicConfig(&current)
	if err != nil {
		return nil, err
	}

	values := map[string]any{key: value}
	if err := restoreRedactedConfigFields(values, config.Settings[section], section); err != nil {
		return nil, err
	}
	value = values[key]

	if err := validateConfigValue(section, key, value); err != nil {
		return nil, err
	}

	if config.Settings == nil {
		config.Settings = map[string]map[string]any{}
	}
	if config.Settings[section] == nil {
		config.Settings[section] = map[string]any{}
	}
	config.Settings[section][key] = value
	if versionId != "" {
		config.VersionId = versionId
	}
	return s.UpdateDynamicConfig(ctx, config, false)
}

// DeleteConfigValue removes one dynamic config field, immediately reverting
// to the static openrun.toml value
func (s *Server) DeleteConfigValue(ctx context.Context, section, key string, versionId string) (*types.DynamicConfig, error) {
	if err := s.enforceGlobalPerm(ctx, types.PermissionConfigUpdate, ""); err != nil {
		return nil, err
	}

	current := s.GetDynamicConfig()
	config, err := copyDynamicConfig(&current)
	if err != nil {
		return nil, err
	}
	if config.Settings[section] == nil || config.Settings[section][key] == nil {
		return nil, fmt.Errorf("no dynamic config value for %s %s", section, key)
	}
	delete(config.Settings[section], key)
	if len(config.Settings[section]) == 0 {
		delete(config.Settings, section)
	}
	if versionId != "" {
		config.VersionId = versionId
	}
	return s.UpdateDynamicConfig(ctx, config, false)
}

// validateRBACGrants rejects an empty grant list while RBAC is enforced:
// with no grants every principal except admin loses every app and
// management API, which is never an intended dynamic update (the default
// config ships one grant; dev/test setups without enforcement use
// security.unsafe_disable_rbac). Also rejects empty grant target entries,
// which a stored config may carry (as entries matching nothing). Applies to
// dynamic updates only - a stored config is never rewritten by this check
func (s *Server) validateRBACGrants(candidate *types.RBACConfig) error {
	if s.rbacManager.ConfigEnabled() && len(candidate.Grants) == 0 {
		return fmt.Errorf("rbac.grants: at least one grant is required while RBAC is enforced - an empty grant list would lock every user except admin out of every app and management API")
	}
	if err := rbac.ValidateGrantTargets(candidate); err != nil {
		return fmt.Errorf("rbac.grants: %w", err)
	}
	return nil
}

// enforceAdminSurfaceChange rejects a change from before to after that
// alters who holds the admin permission (see rbac.AdminSurface) unless the
// caller holds admin:manage (or admin). config:update alone must not be a
// route to admin: without this check a config editor could add themselves
// to an admin group or grant. Unlike the self-lockout check this is never
// bypassed by force. Trusted UDS calls are exempt like every other check
func (s *Server) enforceAdminSurfaceChange(ctx context.Context, before, after *rbac.AdminSurface) error {
	if !s.rbacManager.APIEnforced(ctx) {
		return nil
	}
	change := before.Diff(after)
	if change == "" {
		return nil
	}
	if err := s.enforceGlobalPerm(ctx, types.PermissionAdminManage, ""); err != nil {
		return fmt.Errorf("%s: changing who holds the admin permission requires the admin:manage permission: %w", change, err)
	}
	return nil
}

// validateRBACCandidate runs the full config validation (the same checks the
// file upload path runs) plus the lockout check: publishing a config which
// removes the caller's own config:update permission requires force
func (s *Server) validateRBACCandidate(ctx context.Context, candidate *types.RBACConfig, force bool) error {
	if err := s.validateRBACGrants(candidate); err != nil {
		return err
	}
	scratch, err := rbac.NewRBACHandler(s.Logger, candidate, s.Config())
	if err != nil {
		return fmt.Errorf("invalid rbac config: %w", err)
	}

	// Include remote API and --as callers, which have enforcement markers but
	// no APP_AUTH. Trusted UDS calls are exempt; admin cannot lock itself out.
	user := system.GetContextUserId(ctx)
	callerSubject := s.rbacManager.APIEnforced(ctx)
	if s.rbacManager.ConfigEnabled() && callerSubject && user != "" && user != types.ADMIN_USER && !force {
		authorized, err := scratch.AuthorizeUserPerm(user, system.GetContextGroups(ctx), types.PermissionConfigUpdate)
		if err != nil {
			return err
		}
		if !authorized {
			return fmt.Errorf("this change would remove your own config:update permission, locking you out of configuration changes. Use force to publish anyway")
		}
	}
	return nil
}

// PublishRBACConfig validates the draft config and swaps it live atomically.
// draftVersion must match the current draft (the publisher has seen the
// latest edits); the live config must still be the draft's base version
// unless force is set (a CLI file upload mid-draft surfaces here)
func (s *Server) PublishRBACConfig(ctx context.Context, draftVersion string, force bool) (*types.DynamicConfig, error) {
	draft, err := s.db.GetConfigDraft(ctx)
	if err == metadata.ErrNoConfigDraft {
		return nil, fmt.Errorf("no staged config changes to publish")
	} else if err != nil {
		return nil, err
	}
	if draft.DraftVersion != draftVersion {
		return nil, fmt.Errorf("draft was updated by %s since you loaded it, reload and retry", draft.UpdatedBy)
	}

	config := s.GetDynamicConfig()
	if config.VersionId != draft.BaseVersion && !force {
		return nil, fmt.Errorf("the live config changed since this draft was created (by upload or restore), review the draft against the current config. Use force to publish anyway")
	}

	candidate, err := copyRBACConfig(&draft.RBAC)
	if err != nil {
		return nil, err
	}
	if err := s.validateRBACCandidate(ctx, candidate, force); err != nil {
		return nil, err
	}

	config.RBAC = *candidate
	updated, err := s.UpdateDynamicConfig(ctx, &config, false)
	if err != nil {
		return nil, err
	}
	if err := s.db.DeleteConfigDraft(ctx); err != nil {
		return nil, err
	}
	return updated, nil
}

// DiscardRBACDraft drops the staged config changes. draftVersion is the CAS
// token: only a draft state the caller has actually seen can be discarded
func (s *Server) DiscardRBACDraft(ctx context.Context, draftVersion string) error {
	if err := s.enforceGlobalPerm(ctx, types.PermissionConfigUpdate, ""); err != nil {
		return err
	}

	draft, err := s.db.GetConfigDraft(ctx)
	if err == metadata.ErrNoConfigDraft {
		return fmt.Errorf("no staged config changes to discard")
	} else if err != nil {
		return err
	}
	if draft.DraftVersion != draftVersion {
		return fmt.Errorf("draft was updated by %s since you loaded it, reload and review before discarding", draft.UpdatedBy)
	}
	return s.db.DeleteConfigDraft(ctx)
}

// ListConfigHistory returns the dynamic config snapshots, newest first
func (s *Server) ListConfigHistory(ctx context.Context) ([]types.ConfigHistoryEntry, error) {
	if err := s.enforceGlobalPerm(ctx, types.PermissionConfigRead, ""); err != nil {
		return nil, err
	}
	return s.db.ListConfigHistory(ctx)
}

// GetConfigVersion returns one full config snapshot from the history. Secret
// values are redacted like GetConfigResponse; RestoreConfig reads the stored
// snapshot directly
func (s *Server) GetConfigVersion(ctx context.Context, versionId string) (*types.DynamicConfig, error) {
	if err := s.enforceGlobalPerm(ctx, types.PermissionConfigRead, ""); err != nil {
		return nil, err
	}
	snapshot, err := s.db.GetConfigVersion(ctx, versionId)
	if err != nil {
		return nil, err
	}
	if s.rbacManager.APIEnforced(ctx) {
		return redactedDynamicConfig(snapshot)
	}
	return snapshot, nil
}

// RestoreConfig restores the full dynamic config from a history snapshot. The
// restore is validated like a publish and written as a new version, keeping
// the history linear. An open draft is unaffected (it CAS's against its base
// version at publish time)
func (s *Server) RestoreConfig(ctx context.Context, historyVersionId string, force bool) (*types.DynamicConfig, error) {
	if err := s.enforceGlobalPerm(ctx, types.PermissionConfigUpdate, ""); err != nil {
		return nil, err
	}

	snapshot, err := s.db.GetConfigVersion(ctx, historyVersionId)
	if err != nil {
		return nil, err
	}
	if err := s.validateRBACCandidate(ctx, &snapshot.RBAC, force); err != nil {
		return nil, err
	}
	// The entries and settings the restore changes are validated by
	// UpdateDynamicConfig, like any other full document update

	current := s.GetDynamicConfig()
	candidate := *snapshot
	candidate.VersionId = current.VersionId
	return s.UpdateDynamicConfig(ctx, &candidate, false)
}
