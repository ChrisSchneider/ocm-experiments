package ocx

import (
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestDocker_CommandIsSandboxed(t *testing.T) {
	d := Docker{CacheDir: "/cache"}
	cmd := d.Command(Job{Tool: "trivy", Image: "aquasec/trivy:0.72.0", Args: []string{"image", "x"}, Out: "/o",
		In: map[string]string{"/h/sbom.json": "/in/sbom.json"}, Env: map[string]string{"A": "b"}})
	line := strings.Join(cmd, " ")
	for _, want := range []string{"--read-only", "--cap-drop ALL", "--network none", "-v /h/sbom.json:/in/sbom.json:ro",
		"-v /o:/out", "-v /cache/trivy:/cache", "-e A=b", "-e XDG_CACHE_HOME=/cache"} {
		assert.Contains(t, line, want)
	}
	assert.Equal(t, []string{"aquasec/trivy:0.72.0", "image", "x"}, cmd[len(cmd)-3:], "image, then the tool's args as separate arguments")
	assert.NotContains(t, line, "docker.sock")

	cmd = d.Command(Job{Tool: "trivy", Image: "i", Network: true, Out: "/o"})
	assert.False(t, slices.Contains(cmd, "none"), "a tool that needs the network gets it")

	cmd = Docker{CacheDir: "/cache", Network: "testnet"}.Command(Job{Tool: "k", Image: "i", Network: true, Entrypoint: "kubescape", Out: "/o"})
	line = strings.Join(cmd, " ")
	assert.Contains(t, line, "--network testnet")
	assert.Contains(t, line, "--entrypoint kubescape")
}
