// SPDX-License-Identifier: Apache-2.0

package logiccheck

import (
	"fmt"
	"go/ast"
	"go/token"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

const (
	kindImpossibleBitmask = "logic_impossible_bitmask"
	kindPowerXOR          = "logic_power_xor"
	kindBadShift          = "logic_bad_shift"
)

// checkBitwiseAndShift checks for impossible bitmask comparisons, XOR-as-exponent
// traps (2 ^ N, 10 ^ N), and out-of-range shift counts (< 0 or >= 64).
func checkBitwiseAndShift(fset *token.FileSet, pkgName, fnName string, be *ast.BinaryExpr) []report.Finding {
	var out []report.Finding

	switch be.Op {
	case token.EQL, token.NEQ:
		if fnd, hit := checkBitmaskComparison(fset, pkgName, fnName, be); hit {
			out = append(out, fnd)
		}
	case token.XOR:
		// Catch literal `2 ^ N` or `10 ^ N` where author likely meant exponentiation.
		lVal, lok := parseIntConst(be.X)
		rVal, rok := parseIntConst(be.Y)
		if lok && rok && (lVal == 2 || lVal == 10) && rVal >= 2 && rVal <= 63 {
			// Skip hex/binary literals (0x..., 0b...) which indicate intentional bit ops.
			if isDecimalIntLit(be.X) && isDecimalIntLit(be.Y) {
				out = append(out, makeFinding(fset, pkgName, fnName, be.Pos(), kindPowerXOR,
					report.StatusWarning, report.SeverityWarning,
					fmt.Sprintf("%d ^ %d computes bitwise XOR (%d), not exponentiation (%d**%d)",
						lVal, rVal, lVal^rVal, lVal, rVal),
					fmt.Sprintf("Use `1 << %d` for powers of 2 or `math.Pow` for exponentiation; use hex literals if XOR is intentional.", rVal)))
			}
		}
	case token.SHL, token.SHR:
		if shiftAmt, ok := parseIntConst(be.Y); ok {
			if shiftAmt < 0 || shiftAmt >= 64 {
				out = append(out, makeFinding(fset, pkgName, fnName, be.Pos(), kindBadShift,
					report.StatusFailed, report.SeverityError,
					fmt.Sprintf("invalid shift count %d in %s (must be in [0, 63])", shiftAmt, renderNode(be)),
					"Fix the shift count to stay within the integer bit width."))
			}
		}
	}
	return out
}

func checkBitmaskComparison(fset *token.FileSet, pkgName, fnName string, be *ast.BinaryExpr) (report.Finding, bool) {
	// Normalize so bitExpr is on LHS and constVal is on RHS.
	var bitExpr *ast.BinaryExpr
	var constVal int64
	if b, ok := unwrapParens(be.X).(*ast.BinaryExpr); ok {
		if v, ok := parseIntConst(be.Y); ok {
			bitExpr = b
			constVal = v
		}
	}
	if bitExpr == nil {
		if b, ok := unwrapParens(be.Y).(*ast.BinaryExpr); ok {
			if v, ok := parseIntConst(be.X); ok {
				bitExpr = b
				constVal = v
			}
		}
	}
	if bitExpr == nil {
		return report.Finding{}, false
	}

	// Extract constant mask from bitExpr (either operand).
	var mask int64
	hasMask := false
	if v, ok := parseIntConst(bitExpr.Y); ok {
		mask = v
		hasMask = true
	} else if v, ok := parseIntConst(bitExpr.X); ok {
		mask = v
		hasMask = true
	}
	if !hasMask {
		return report.Finding{}, false
	}

	switch bitExpr.Op {
	case token.AND:
		// (x & mask) == val is impossible if val has bits set outside mask.
		if constVal&^mask != 0 {
			return makeFinding(fset, pkgName, fnName, be.Pos(), kindImpossibleBitmask,
				report.StatusFailed, report.SeverityError,
				fmt.Sprintf("impossible bitmask comparison: %s (bits in 0x%x are masked out by 0x%x)",
					renderNode(be), uint64(constVal), uint64(mask)),
				"Fix the bitmask or compared constant so the mask covers all bits of the target value."), true
		}
	case token.OR:
		// (x | mask) == 0 is impossible when mask != 0; (x | mask) != 0 is always true.
		if mask != 0 && constVal == 0 {
			return makeFinding(fset, pkgName, fnName, be.Pos(), kindImpossibleBitmask,
				report.StatusFailed, report.SeverityError,
				fmt.Sprintf("constant bitmask comparison: %s is always %v because mask 0x%x is non-zero",
					renderNode(be), be.Op == token.NEQ, uint64(mask)),
				"Did you mean bitwise AND (`&`) instead of OR (`|`)?"), true
		}
	}
	return report.Finding{}, false
}

func unwrapParens(e ast.Expr) ast.Expr {
	for {
		pe, ok := e.(*ast.ParenExpr)
		if !ok {
			return e
		}
		e = pe.X
	}
}

func isDecimalIntLit(e ast.Expr) bool {
	bl, ok := unwrapParens(e).(*ast.BasicLit)
	if !ok || bl.Kind != token.INT || len(bl.Value) == 0 {
		return false
	}
	if len(bl.Value) >= 2 && bl.Value[0] == '0' && (bl.Value[1] == 'x' || bl.Value[1] == 'X' || bl.Value[1] == 'b' || bl.Value[1] == 'B' || bl.Value[1] == 'o' || bl.Value[1] == 'O') {
		return false
	}
	return true
}
