// SPDX-License-Identifier: Apache-2.0

package autotest

import (
	"fmt"
	"strings"

	"github.com/NullPunktsystems/syubil/pkg/testspec"
)

func emitFallbackSpecs(
	calls *strings.Builder,
	pkgName string,
	specs []testspec.Directive,
	usesReflect *bool,
	usesStrings *bool,
) int {
	added := 0
	for _, d := range specs {
		switch d.Kind {
		case testspec.KindCase, testspec.KindMethod:
			if d.Case != nil && d.Case.Op != "" && len(d.Case.RHSExprs) == 1 {
				*usesReflect = true
				added++
				calls.WriteString(fmt.Sprintf("\trunGuard(%q, %q, \"inline_spec\", %q, func() { got := %s; want := %s; if !reflect.DeepEqual(got, want) { addFail(%q, %q, \"inline_spec\", fmt.Sprintf(\"got %%#v want %%#v\", got, want), %q) } })\n",
					pkgName, d.FuncName, d.Raw, d.Case.LHS, d.Case.RHS, pkgName, d.FuncName, d.Raw))
			}
		case testspec.KindErrorCase:
			if d.ErrorCase != nil {
				added++
				if d.ErrorCase.Contains != "" {
					*usesStrings = true
					calls.WriteString(fmt.Sprintf("\trunGuard(%q, %q, \"inline_spec\", %q, func() { _, err := %s; if err == nil || !strings.Contains(err.Error(), %q) { addFail(%q, %q, \"inline_spec\", fmt.Sprintf(\"expected error containing %%q, got %%v\", %q, err), %q) } })\n",
						pkgName, d.FuncName, d.Raw, d.ErrorCase.Call, d.ErrorCase.Contains, pkgName, d.FuncName, d.ErrorCase.Contains, d.Raw))
				} else {
					calls.WriteString(fmt.Sprintf("\trunGuard(%q, %q, \"inline_spec\", %q, func() { _, err := %s; if err == nil { addFail(%q, %q, \"inline_spec\", \"expected non-nil error\", %q) } })\n",
						pkgName, d.FuncName, d.Raw, d.ErrorCase.Call, pkgName, d.FuncName, d.Raw))
				}
			}
		case testspec.KindStateMachine:
			if d.StateMachine != nil {
				added++
				var seq strings.Builder
				seq.WriteString(fmt.Sprintf("sm := %s(); ", d.StateMachine.Constructor))
				for _, m := range d.StateMachine.Methods {
					seq.WriteString(fmt.Sprintf("sm.%s(); ", m))
				}
				calls.WriteString(fmt.Sprintf("\trunGuard(%q, %q, \"lifecycle\", %q, func() { %s })\n",
					pkgName, d.StateMachine.Constructor, d.Raw, seq.String()))
			}
		case testspec.KindScenario:
			if d.Scenario != nil && len(d.Scenario.Steps) > 0 {
				added++
				var body strings.Builder
				for _, step := range d.Scenario.Steps {
					if step.IsAssert {
						body.WriteString(fmt.Sprintf("if !(%s) { addFail(%q, %q, \"inline_spec\", %q, %q); return }; ",
							step.Raw, pkgName, d.Scenario.Name, "scenario assertion failed: "+step.Raw, d.Raw))
					} else {
						body.WriteString(step.Raw + "; ")
					}
				}
				calls.WriteString(fmt.Sprintf("\trunGuard(%q, %q, \"inline_spec\", %q, func() { %s })\n",
					pkgName, d.Scenario.Name, d.Raw, body.String()))
			}
		}
	}
	return added
}
