package evstore

import (
	"fmt"
	"strings"
	"sync"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
	"golang.org/x/mod/semver"
)

// The CEL environment is small on purpose: one variable `finding` (a map of strings) and vercmp(a, b) for versions.
//
//	finding.key == "CVE-2025-1234" && vercmp(finding.version, "1.3.0") < 0
var env = sync.OnceValues(func() (*cel.Env, error) {
	return cel.NewEnv(
		cel.Variable("finding", cel.MapType(cel.StringType, cel.DynType)),
		cel.Function("vercmp", cel.Overload("vercmp_string_string", []*cel.Type{cel.StringType, cel.StringType}, cel.IntType,
			cel.BinaryBinding(func(a, b ref.Val) ref.Val {
				return types.Int(semver.Compare(v(a.Value().(string)), v(b.Value().(string))))
			}))))
})

func v(s string) string {
	if strings.HasPrefix(s, "v") {
		return s
	}
	return "v" + s
}

var programs sync.Map // expression -> cel.Program, compiled once

func compile(expr string) (cel.Program, error) {
	if p, ok := programs.Load(expr); ok {
		return p.(cel.Program), nil
	}
	e, err := env()
	if err != nil {
		return nil, err
	}
	ast, iss := e.Compile(expr)
	if iss.Err() != nil {
		return nil, iss.Err()
	}
	if ast.OutputType() != cel.BoolType {
		return nil, fmt.Errorf("expression must evaluate to a bool, not %s", ast.OutputType())
	}
	p, err := e.Program(ast)
	if err != nil {
		return nil, err
	}
	programs.Store(expr, p)
	return p, nil
}

func evalCEL(expr string, finding map[string]any) (bool, error) {
	p, err := compile(expr)
	if err != nil {
		return false, err
	}
	out, _, err := p.Eval(map[string]any{"finding": finding})
	if err != nil {
		return false, err
	}
	b, _ := out.Value().(bool)
	return b, nil
}
