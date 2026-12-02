// Package ocm opens OCM component versions for ocx, wrapping the OCM bindings
// (ocm.software/open-component-model/bindings/go). Copied from the repo-wide helper of the poc-v0 code, trimmed to what ocx uses.
// CGO is disabled throughout.
package ocm

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"sigs.k8s.io/yaml"

	genericv1 "ocm.software/open-component-model/bindings/go/configuration/generic/v1/spec"
	descriptor "ocm.software/open-component-model/bindings/go/descriptor/runtime"
	httpv1alpha1 "ocm.software/open-component-model/bindings/go/http/spec/config/v1alpha1"
	newoci "ocm.software/open-component-model/bindings/go/oci"
	urlresolver "ocm.software/open-component-model/bindings/go/oci/resolver/url"
	ociaccess "ocm.software/open-component-model/bindings/go/oci/spec/access"
	accessv1 "ocm.software/open-component-model/bindings/go/oci/spec/access/v1"
)

// LoadHTTPConfig reads the HTTP client settings (e.g. per-host plainHTTP) from an
// OCM config file. An empty path means ~/.ocmconfig, which may be absent.
func LoadHTTPConfig(path string) (*httpv1alpha1.Config, error) {
	explicit := path != ""
	if !explicit {
		home, err := os.UserHomeDir()
		if err != nil {
			return httpv1alpha1.ResolveHTTPConfig(nil)
		}
		path = filepath.Join(home, ".ocmconfig")
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) && !explicit {
		return httpv1alpha1.ResolveHTTPConfig(nil)
	}
	if err != nil {
		return nil, fmt.Errorf("reading OCM config: %w", err)
	}
	var generic genericv1.Config
	if err := yaml.Unmarshal(data, &generic); err != nil {
		return nil, fmt.Errorf("parsing OCM config %s: %w", path, err)
	}
	return httpv1alpha1.ResolveHTTPConfig(&generic)
}

// Open parses an OCM reference of the form <registry>//component:version,
// opens the OCI repository for that registry, and returns the component descriptor.
//
// The returned Repository is used for subsequent GetLocalResource calls.
// External OCI resources (ociImage access type) are accessed via their ImageReference.
// httpCfg (from LoadHTTPConfig, may be nil) decides e.g. which hosts use plain HTTP.
func Open(ctx context.Context, ref string, httpCfg *httpv1alpha1.Config) (*newoci.Repository, *descriptor.Descriptor, error) {
	registry, component, version, err := parseRef(ref)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid OCM ref %q: %w", ref, err)
	}
	resolver, err := urlresolver.New(
		urlresolver.WithBaseURL(registry),
		urlresolver.WithPlainHTTP(false),
		urlresolver.WithHTTPConfig(httpCfg),
	)
	if err != nil {
		return nil, nil, fmt.Errorf("creating resolver for %q: %w", registry, err)
	}
	repo, err := newoci.NewRepository(newoci.WithResolver(resolver))
	if err != nil {
		return nil, nil, fmt.Errorf("opening OCI repository: %w", err)
	}
	desc, err := repo.GetComponentVersion(ctx, component, version)
	if err != nil {
		return nil, nil, fmt.Errorf("getting component version %q: %w", ref, err)
	}
	return repo, desc, nil
}

// OciRef returns the OCI image reference from a resource's access spec,
// or "" for non-OCI resources (local blobs, helm charts, etc.).
func OciRef(r *descriptor.Resource) string {
	if r == nil || r.Access == nil {
		return ""
	}
	if oci, ok := r.Access.(*accessv1.OCIImage); ok {
		return oci.ImageReference
	}
	// Descriptors read from a repository carry the access untyped (*runtime.Raw);
	// the bindings' scheme converts every OCI image access type, legacy names included.
	var oci accessv1.OCIImage
	if err := ociaccess.Scheme.Convert(r.Access, &oci); err != nil {
		return ""
	}
	return oci.ImageReference
}

// parseRef splits "<registry>//component:version".
func parseRef(ref string) (registry, component, version string, err error) {
	// Skip a URL scheme so the "//" in "http://" is not taken as the separator.
	start := 0
	if i := strings.Index(ref, "://"); i >= 0 {
		start = i + len("://")
	}
	idx := strings.Index(ref[start:], "//")
	if idx < 0 {
		return "", "", "", fmt.Errorf("missing '//' separator")
	}
	idx += start
	registry = ref[:idx]
	rest := ref[idx+2:]
	i := strings.LastIndex(rest, ":")
	if i < 0 {
		return "", "", "", fmt.Errorf("missing version (expected component:version after '//')")
	}
	return registry, rest[:i], rest[i+1:], nil
}

// PlainHTTP reports whether the OCM config says host uses plain HTTP. cfg may be nil.
func PlainHTTP(cfg *httpv1alpha1.Config, host string) bool {
	if cfg == nil {
		return false
	}
	p := cfg.ResolveHost(host).PlainHTTP
	return p != nil && *p
}
