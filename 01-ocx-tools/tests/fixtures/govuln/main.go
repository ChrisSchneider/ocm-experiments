// govuln is the fixture binary of the VEX triage test: it requires golang.org/x/text v0.3.7, a version with
// known advisories (so trivy reports them), but only prints a language tag and never calls the vulnerable
// parser (so govulncheck's binary mode can say "not affected").
package main

import (
	"fmt"

	"golang.org/x/text/language"
)

func main() { fmt.Println(language.English) }
