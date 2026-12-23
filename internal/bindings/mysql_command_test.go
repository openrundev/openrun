// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

package bindings

import "testing"

func TestMysqlCommandKind(t *testing.T) {
	tests := []struct {
		command string
		keyword string
		rows    bool
	}{
		{"select 1", "SELECT", true},
		{"  \n show tables", "SHOW", true},
		{"SELECT\n  id\nFROM t", "SELECT", true},
		{"select\tid from t", "SELECT", true},
		{"SHOW\nTABLES", "SHOW", true},
		{"explain\nselect 1", "EXPLAIN", true},
		{"with\n x as (select 1) select * from x", "WITH", true},
		{"insert into t values (1)", "INSERT", false},
		{"insert\ninto t values (1)", "INSERT", false},
		{"create\ttable t (id int)", "CREATE", false},
		{"", "", false},
	}
	for _, tt := range tests {
		keyword, rows := mysqlCommandKind(tt.command)
		if keyword != tt.keyword || rows != tt.rows {
			t.Errorf("mysqlCommandKind(%q) = (%q, %v), want (%q, %v)", tt.command, keyword, rows, tt.keyword, tt.rows)
		}
	}
}
