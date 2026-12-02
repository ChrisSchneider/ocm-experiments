package ocm

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	descriptor "ocm.software/open-component-model/bindings/go/descriptor/runtime"
	accessv1 "ocm.software/open-component-model/bindings/go/oci/spec/access/v1"
	"ocm.software/open-component-model/bindings/go/runtime"
)

func TestParseRef(t *testing.T) {
	for _, tc := range []struct{ ref, registry, component, version string }{
		{"ghcr.io/org//ocm.software/demo:1.0.0", "ghcr.io/org", "ocm.software/demo", "1.0.0"},
		{"http://registry:5000//ocm.software/demo:1.0.0", "http://registry:5000", "ocm.software/demo", "1.0.0"},
		{"https://ghcr.io/org//ocm.software/demo:1.0.0", "https://ghcr.io/org", "ocm.software/demo", "1.0.0"},
	} {
		registry, component, version, err := parseRef(tc.ref)
		require.NoError(t, err, tc.ref)
		assert.Equal(t, []string{tc.registry, tc.component, tc.version}, []string{registry, component, version}, tc.ref)
	}
	for _, bad := range []string{
		"not-a-valid-ref",                         // no '//' separator
		"http://registry:5000/no-separator:1.0.0", // the scheme's '//' is not the separator
		"registry.example.com//component-no-version",
	} {
		_, _, _, err := parseRef(bad)
		assert.Error(t, err, bad)
	}
}

func TestOpen_Errors(t *testing.T) {
	for _, ref := range []string{
		"not-a-valid-ref", // rejected before any network access
		"localhost:65535//does.not.exist/fake:0.0.0", // unreachable registry
	} {
		_, _, err := Open(context.Background(), ref, nil)
		assert.Error(t, err, ref)
	}
}

func TestLoadHTTPConfig_PlainHTTPHost(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ocmconfig")
	require.NoError(t, os.WriteFile(path, []byte(`type: generic.config.ocm.software/v1
configurations:
  - type: http.config.ocm.software/v1alpha1
    hosts:
      registry:5000:
        plainHTTP: true
`), 0o600))
	cfg, err := LoadHTTPConfig(path)
	require.NoError(t, err)
	plain := cfg.ResolveHost("registry:5000").PlainHTTP
	require.NotNil(t, plain)
	assert.True(t, *plain)

	_, err = LoadHTTPConfig(filepath.Join(t.TempDir(), "missing"))
	assert.Error(t, err, "an explicitly named config file must exist")
}

func TestOciRef(t *testing.T) {
	typed := &descriptor.Resource{Access: &accessv1.OCIImage{
		Type: runtime.NewVersionedType(accessv1.OCIImageType, accessv1.Version), ImageReference: "ghcr.io/acme/app:1.0",
	}}
	assert.Equal(t, "ghcr.io/acme/app:1.0", OciRef(typed))

	// As read from a repository: untyped, with a legacy type name.
	raw := &runtime.Raw{}
	require.NoError(t, json.Unmarshal([]byte(`{"type":"ociArtifact","imageReference":"ghcr.io/acme/app:1.0"}`), raw))
	assert.Equal(t, "ghcr.io/acme/app:1.0", OciRef(&descriptor.Resource{Access: raw}))

	localBlob := &runtime.Raw{}
	require.NoError(t, json.Unmarshal([]byte(`{"type":"localBlob/v1","localReference":"sha256:abc","mediaType":"x"}`), localBlob))
	assert.Empty(t, OciRef(&descriptor.Resource{Access: localBlob}))
	assert.Empty(t, OciRef(nil))
}

func TestPlainHTTP(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ocmconfig")
	require.NoError(t, os.WriteFile(path, []byte(`type: generic.config.ocm.software/v1
configurations:
  - type: http.config.ocm.software/v1alpha1
    hosts:
      registry:5000:
        plainHTTP: true
`), 0o600))
	cfg, err := LoadHTTPConfig(path)
	require.NoError(t, err)
	assert.True(t, PlainHTTP(cfg, "registry:5000"))
	assert.False(t, PlainHTTP(cfg, "ghcr.io"))
	assert.False(t, PlainHTTP(nil, "registry:5000"))
}
