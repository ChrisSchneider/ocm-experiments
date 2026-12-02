package view

import (
	"fmt"
	"slices"
	"time"
)

// Action is one thing to do: fix a package in a resource of a component. It is ranked by what it clears.
type Action struct {
	Component, Version, Resource, Package string
	Clears, Overdue                       int
	Score                                 int
	Why                                   string
	Keys                                  []string
}

var weight = map[string]int{"critical": 8, "high": 4, "medium": 2, "low": 1}

// actions ranks (component, resource, package) by findings cleared, weighted by severity, overdue counting double.
// One transparent rule: the numbers are returned with each action. `overdue` is 02's default SLA, not a policy.
func actions(items map[string][]map[string]any, _ time.Time, top int) []Action {
	by := map[string]*Action{}
	for _, fs := range items {
		for _, f := range fs {
			k := str(f["component"]) + "|" + str(f["version"]) + "|" + str(f["resource"]) + "|" + str(f["package"])
			a := by[k]
			if a == nil {
				a = &Action{Component: str(f["component"]), Version: str(f["version"]), Resource: str(f["resource"]), Package: str(f["package"])}
				by[k] = a
			}
			w := max(weight[str(f["severity"])], 1)
			if f["overdue"] == true {
				w *= 2
				a.Overdue++
			}
			a.Score += w
			a.Clears++
			a.Keys = append(a.Keys, str(f["key"]))
		}
	}
	out := make([]Action, 0, len(by))
	for _, a := range by {
		a.Why = fmt.Sprintf("clears %d findings (%d overdue), score %d", a.Clears, a.Overdue, a.Score)
		out = append(out, *a)
	}
	slices.SortFunc(out, func(x, y Action) int { return y.Score - x.Score })
	return out[:min(top, len(out))]
}
