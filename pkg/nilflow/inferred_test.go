// SPDX-License-Identifier: Apache-2.0

package nilflow

import (
	"strings"
	"testing"
)

func TestNilFlow_InferredCallGraphSummaries(t *testing.T) {
	src := `package sample

import "errors"

type Session struct{ ID int }

func leafUse(s *Session) int {
	return s.ID
}

func midUse(s *Session) int {
	return leafUse(s)
}

func BadPassNil() int {
	return midUse(nil)
}

func GoodPassNonNil() int {
	return midUse(&Session{ID: 42})
}

func LoadStrict(id int) (*Session, error) {
	if id <= 0 {
		return nil, errors.New("bad id")
	}
	return &Session{ID: id}, nil
}

func FindOptional(id int) (*Session, error) {
	if id < 0 {
		return nil, errors.New("neg")
	}
	if id == 0 {
		return nil, nil
	}
	return &Session{ID: id}, nil
}

func SafeUseStrict(id int) int {
	s, err := LoadStrict(id)
	if err != nil {
		return 0
	}
	return s.ID
}

func BadUseOptional(id int) int {
	s, err := FindOptional(id)
	if err != nil {
		return 0
	}
	return s.ID
}
`
	findings, err := CheckSources("sample", map[string]string{"sample.go": src}, Options{})
	if err != nil {
		t.Fatalf("CheckSources: %v", err)
	}

	var gotPassNil, gotOptional bool
	for _, f := range findings {
		if f.RuleID != RuleNilFlow {
			t.Errorf("expected RuleID %s, got %s", RuleNilFlow, f.RuleID)
		}
		switch f.Function {
		case "BadPassNil":
			if strings.Contains(f.Message, "inferred via") {
				gotPassNil = true
			}
		case "BadUseOptional":
			if strings.Contains(f.Message, "FindOptional") {
				gotOptional = true
			}
		case "GoodPassNonNil", "SafeUseStrict":
			t.Errorf("unexpected false positive in %s: %s", f.Function, f.Message)
		}
	}
	if !gotPassNil {
		t.Fatalf("expected inferred nil finding in BadPassNil; findings=%+v", findings)
	}
	if !gotOptional {
		t.Fatalf("expected inferred nil finding in BadUseOptional; findings=%+v", findings)
	}
}
