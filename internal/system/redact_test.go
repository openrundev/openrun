// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

package system

import (
	"net/http/httptest"
	"testing"
)

func TestRedactQuery(t *testing.T) {
	tests := []struct{ in, want string }{
		{"", ""},
		{"a=1&b=2", "a=1&b=2"},
		{"paramName=key&paramValue=s3cret&appPathGlob=%2Fapp", "paramName=key&paramValue=REDACTED&appPathGlob=%2Fapp"},
		{"paramValue=s3cret", "paramValue=REDACTED"},
		{"a=1&paramValue=s3cret", "a=1&paramValue=REDACTED"},
		{"PARAMVALUE=s3cret&a=1", "PARAMVALUE=REDACTED&a=1"},
		{"param%56alue=s3cret", "param%56alue=REDACTED"},
		{"code=abc&state=xyz", "code=REDACTED&state=xyz"},
		{"code=a=b&x=1", "code=REDACTED&x=1"},
		{"a=1&&token=t&", "a=1&&token=REDACTED&"},
		{"token&a=1", "token&a=1"}, // no value to redact
		{"mycode=1&codes=2", "mycode=1&codes=2"},
		{"access_token=a&id_token=b&api_key=c", "access_token=REDACTED&id_token=REDACTED&api_key=REDACTED"},
	}
	for _, tc := range tests {
		if got := RedactQuery(tc.in); got != tc.want {
			t.Errorf("RedactQuery(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestRedactedRequestURI(t *testing.T) {
	tests := []struct{ in, want string }{
		{"/app/x", "/app/x"},
		{"/app/x?page=2", "/app/x?page=2"},
		{"/_openrun/update_param?paramName=k&paramValue=s3cret", "/_openrun/update_param?paramName=k&paramValue=REDACTED"},
		{"/a%20b?code=abc", "/a%20b?code=REDACTED"},
	}
	for _, tc := range tests {
		if got := RedactedRequestURI(httptest.NewRequest("GET", tc.in, nil)); got != tc.want {
			t.Errorf("RedactedRequestURI(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
