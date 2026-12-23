package main

import (
	"fmt"
	"strings"

	"github.com/akha-security/akca/engine/internal/config"
)

func cloneStringMap(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func hasAuthProfileID(cfg *config.ScanConfig, id string) bool {
	for _, p := range cfg.AuthProfiles {
		if strings.EqualFold(strings.TrimSpace(p.ID), id) {
			return true
		}
	}
	return false
}

func hasRoleProfileID(cfg *config.ScanConfig, id string) bool {
	for _, r := range cfg.RoleProfiles {
		if strings.EqualFold(strings.TrimSpace(r.ID), id) {
			return true
		}
	}
	return false
}

func ensureAuthAndRoleProfile(cfg *config.ScanConfig, id, name string, cookies map[string]string, headers map[string]string) {
	if !hasAuthProfileID(cfg, id) {
		cfg.AuthProfiles = append(cfg.AuthProfiles, config.AuthProfile{
			ID:      id,
			Name:    name,
			Cookies: cloneStringMap(cookies),
			Headers: cloneStringMap(headers),
		})
	}
	if !hasRoleProfileID(cfg, id) {
		cfg.RoleProfiles = append(cfg.RoleProfiles, config.RoleProfile{
			ID:            id,
			Name:          name,
			AuthProfileID: id,
		})
	}
}

// applyCLIAuthRoles translates concise CLI multi-role flags (--role-b-cookie /
// --role-b-header and --admin-cookie / --admin-header) into AuthProfiles and
// RoleProfiles so the automatic IDOR, tenant isolation, and BFLA auth matrix
// runs without requiring a separate YAML config file.
func applyCLIAuthRoles(
	cfg *config.ScanConfig,
	primaryCookie string,
	primaryHeaders map[string]string,
	roleBCookie string,
	roleBHeaders []string,
	adminCookie string,
	adminHeaders []string,
) error {
	hasRoleB := strings.TrimSpace(roleBCookie) != "" || len(roleBHeaders) > 0
	hasAdmin := strings.TrimSpace(adminCookie) != "" || len(adminHeaders) > 0
	if !hasRoleB && !hasAdmin {
		return nil
	}

	var roleBParsedHeaders map[string]string
	if len(roleBHeaders) > 0 {
		h, err := parseHeaders(roleBHeaders)
		if err != nil {
			return fmt.Errorf("invalid --role-b-header: %w", err)
		}
		roleBParsedHeaders = h
	}
	var adminParsedHeaders map[string]string
	if len(adminHeaders) > 0 {
		h, err := parseHeaders(adminHeaders)
		if err != nil {
			return fmt.Errorf("invalid --admin-header: %w", err)
		}
		adminParsedHeaders = h
	}

	// Ensure the primary session (-c / -H or loaded config file) is registered
	// as user_a when alternate roles are supplied so cross-user replay has a
	// baseline owner.
	primaryCookies := cloneStringMap(cfg.SessionCookies)
	if strings.TrimSpace(primaryCookie) != "" {
		primaryCookies = parseCookies(primaryCookie)
	}
	effPrimaryHeaders := primaryHeaders
	if len(effPrimaryHeaders) == 0 {
		effPrimaryHeaders = cfg.CustomHeaders
	}
	if len(primaryCookies) > 0 || len(effPrimaryHeaders) > 0 {
		ensureAuthAndRoleProfile(cfg, "user_a", "Primary User (A)", primaryCookies, effPrimaryHeaders)
	}

	if hasRoleB {
		var cookies map[string]string
		if strings.TrimSpace(roleBCookie) != "" {
			cookies = parseCookies(roleBCookie)
		}
		ensureAuthAndRoleProfile(cfg, "user_b", "Secondary User (B)", cookies, roleBParsedHeaders)
	}

	if hasAdmin {
		var cookies map[string]string
		if strings.TrimSpace(adminCookie) != "" {
			cookies = parseCookies(adminCookie)
		}
		ensureAuthAndRoleProfile(cfg, "admin", "Admin Role", cookies, adminParsedHeaders)
	}
	if len(cfg.AuthProfiles) < 2 {
		return fmt.Errorf("multi-role flags require primary credentials via -c/-H or config file so at least two roles can be compared")
	}
	return nil
}
