// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

package system

import (
	"net/http"
	"net/url"
	"strings"
)

// RedactedValue replaces the value of a sensitive query parameter in logs
const RedactedValue = "REDACTED"

// sensitiveQueryParams are the query parameter names (lower case) whose value
// is a credential and so is never written to a log: the param value of the
// update_param admin API as sent by older clients, the single use codes and
// tokens of the OAuth/SAML login flows, and the common names apps use for
// credentials in a url
var sensitiveQueryParams = map[string]bool{
	"paramvalue":    true,
	"code":          true,
	"token":         true,
	"access_token":  true,
	"id_token":      true,
	"refresh_token": true,
	"client_secret": true,
	"password":      true,
	"passwd":        true,
	"secret":        true,
	"api_key":       true,
	"apikey":        true,
	"key":           true,
	"signature":     true,
	"sig":           true,
	"samlresponse":  true,
	"samlrequest":   true,
}

func isSensitiveQueryParam(name string) bool {
	if strings.ContainsAny(name, "%+") {
		if decoded, err := url.QueryUnescape(name); err == nil {
			name = decoded
		}
	}
	return sensitiveQueryParams[strings.ToLower(name)]
}

// RedactQuery returns the raw query string with the value of every sensitive
// parameter replaced by RedactedValue. The other parameters are returned as
// they were sent. A query without a sensitive parameter is returned as is,
// without allocating
func RedactQuery(rawQuery string) string {
	if rawQuery == "" {
		return rawQuery
	}
	var sb *strings.Builder
	rest := rawQuery
	for pos := 0; rest != ""; {
		var pair string
		pair, rest, _ = strings.Cut(rest, "&")
		pairLen := len(pair)
		name, _, hasValue := strings.Cut(pair, "=")
		if hasValue && isSensitiveQueryParam(name) {
			if sb == nil {
				sb = &strings.Builder{}
				sb.WriteString(rawQuery[:pos]) // the pairs before this one, unchanged
			}
			sb.WriteString(name)
			sb.WriteByte('=')
			sb.WriteString(RedactedValue)
		} else if sb != nil {
			sb.WriteString(pair)
		}
		pos += pairLen
		if pos < len(rawQuery) { // the & separator
			if sb != nil {
				sb.WriteByte('&')
			}
			pos++
		}
	}
	if sb == nil {
		return rawQuery
	}
	return sb.String()
}

// RedactedRequestURI returns the path and query of the request for logging,
// with the sensitive query parameter values redacted (see RedactQuery). Use
// this instead of r.RequestURI or r.URL.String() in log entries
func RedactedRequestURI(r *http.Request) string {
	if r.URL == nil {
		return ""
	}
	if r.URL.RawQuery == "" {
		if r.RequestURI != "" {
			return r.RequestURI
		}
		return r.URL.RequestURI()
	}
	redacted := RedactQuery(r.URL.RawQuery)
	if redacted == r.URL.RawQuery && r.RequestURI != "" {
		return r.RequestURI
	}
	path := r.URL.EscapedPath()
	if path == "" {
		path = "/"
	}
	return path + "?" + redacted
}
