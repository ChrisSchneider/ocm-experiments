package ocx

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseLabel(t *testing.T) {
	got, err := ParseLabel([]byte(`[{"tool":"syft"},{"tool":"trivy","scanners":["vuln","license"],"severity":"HIGH"}]`))
	require.NoError(t, err)
	require.Len(t, got, 2)
	assert.Equal(t, "syft", got[0].Tool)
	assert.Equal(t, []string{"vuln", "license"}, got[1].Flags["scanners"])
	assert.Equal(t, []string{"HIGH"}, got[1].Flags["severity"])
}

func TestParseLabel_Verb(t *testing.T) {
	got, err := ParseLabel([]byte(`[{"tool":"cosign","verb":"attest","from":"syft"}]`))
	assert.ErrorContains(t, err, "not supported yet", "from is still reserved")
	got, err = ParseLabel([]byte(`[{"tool":"cosign","verb":"verify","key":"k"}]`))
	require.NoError(t, err)
	assert.Equal(t, "verify", got[0].Verb)
	assert.Equal(t, []string{"k"}, got[0].Flags["key"], "the verb is not a flag")
	got, err = ParseLabel([]byte(`[{"tool":"trivy"}]`))
	require.NoError(t, err)
	assert.Empty(t, got[0].Verb)
}

func TestParseLabel_Errors(t *testing.T) {
	for in, want := range map[string]string{
		`{"tool":"syft"}`:                          "want a list",
		`[{"scanners":["vuln"]}]`:                  "without a tool",
		`[{"tool":"attest","input":{"$ref":"x"}}]`: "not supported yet",
		`[{"tool":"trivy","scanners":{"a":1}}]`:    "scalar or a list",
	} {
		_, err := ParseLabel([]byte(in))
		assert.ErrorContains(t, err, want, in)
	}
}
