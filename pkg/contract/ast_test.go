// SPDX-License-Identifier: Apache-2.0

package contract

import "testing"

func TestASTZeroValueStringSafety(t *testing.T) {
	t.Parallel()

	exprs := []Expr{
		&IdentExpr{},
		(*IdentExpr)(nil),
		&SelectorExpr{},
		(*SelectorExpr)(nil),
		&NumberExpr{},
		(*NumberExpr)(nil),
		&BoolExpr{},
		(*BoolExpr)(nil),
		&NilExpr{},
		&UnaryExpr{},
		(*UnaryExpr)(nil),
		&BinaryExpr{},
		(*BinaryExpr)(nil),
		&CallExpr{Name: "f", Args: []Expr{nil}},
		(*CallExpr)(nil),
	}
	for i, e := range exprs {
		if s := e.String(); s == "" && i > 0 {
			// Just ensure no panic; empty string is valid for zero IdentExpr/NumberExpr.
			_ = s
		}
	}
}
