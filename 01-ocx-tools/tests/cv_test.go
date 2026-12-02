//go:build e2e

package tests

import (
	"archive/tar"
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	"github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/opencontainers/go-digest"
	"github.com/rogpeppe/go-internal/testscript"

	"ocm.software/open-component-model/bindings/go/blob/inmemory"
	descriptor "ocm.software/open-component-model/bindings/go/descriptor/runtime"
	v2 "ocm.software/open-component-model/bindings/go/descriptor/v2"
	newoci "ocm.software/open-component-model/bindings/go/oci"
	urlresolver "ocm.software/open-component-model/bindings/go/oci/resolver/url"
	accessv1 "ocm.software/open-component-model/bindings/go/oci/spec/access/v1"
	"ocm.software/open-component-model/bindings/go/runtime"
)

const runLabel = "tools.ocm.software/run"

var nonSlug = regexp.MustCompile(`[^a-z0-9]+`)

// cv <spec>… pushes a component version ($CV_VERSION, default 1.0.0) to the test registry. Specs:
//
//	image:<name>[=<dir>]  an ociImage resource: an image with the files of <dir> as its one layer (default: an npm left-pad package)
//	bin:<name>=<file>     an executable, as a local blob
//	chart:<name>=<dir>    a helm chart (type helmChart): <dir> as a tar.gz with <dir>'s name as the top directory, a local blob
//	dir:<name>=<dir>      a directory (type directory): <dir> as a tar.gz, a local blob
//	src:<name>=<dir>      a source of the component: <dir> as a tar.gz; every image resource has it in its srcRefs
//	gsbom:<image>=<file>  an SBOM resource the way Gardener's pipeline stores it: sibling of <image>, same name,
//	                      extraIdentity sbom-format (cyclonedx-1.6, or spdx-2.3 for *.spdx.json), labels with its provenance
//	add:<image>=<path>:<file>  also puts <file> into the image <image> at <path> (e.g. a built binary)
//	label:<name>=<file>   the JSON in <file> as the run label of resource <name>
//	component=<name>      the component name suffix (default: the script's name)
//	ref=<component>@<version>  a reference to another component version
//
// Sets $CV (as the host sees it), $COMP, $VERSION, $DIGEST (the digest of the first image, hex) and
// $EV (the evidence dir of this component version).
func cmdCV(ts *testscript.TestScript, neg bool, args []string) {
	type spec struct{ kind, name, arg string }
	var specs []spec
	labels := map[string][]descriptor.Label{}
	adds := map[string]map[string]string{} // image -> path in the image -> host file
	suffix, refs := "", []string{}
	for _, a := range args {
		kind, rest, ok := strings.Cut(a, ":")
		switch {
		case strings.HasPrefix(a, "component="):
			suffix = strings.TrimPrefix(a, "component=")
		case strings.HasPrefix(a, "ref="):
			refs = append(refs, strings.TrimPrefix(a, "ref="))
		case ok && kind == "add":
			n, arg, _ := strings.Cut(rest, "=")
			p, file, _ := strings.Cut(arg, ":")
			if adds[n] == nil {
				adds[n] = map[string]string{}
			}
			adds[n][p] = ts.MkAbs(file)
		case ok && kind == "label":
			n, file, _ := strings.Cut(rest, "=")
			value := ts.ReadFile(file)
			if !json.Valid([]byte(value)) {
				ts.Fatalf("cv: %s is not JSON", file)
			}
			labels[n] = append(labels[n], descriptor.Label{Name: runLabel, Value: json.RawMessage(value)})
		case ok:
			n, arg, _ := strings.Cut(rest, "=")
			specs = append(specs, spec{kind, n, arg})
		default:
			ts.Fatalf("cv: %q is not <kind>:<name>[=<arg>]", a)
		}
	}
	if neg || len(specs) == 0 {
		ts.Fatalf("usage: cv image:<name>[=<dir>] bin:<name>=<file> chart:<name>=<dir> dir:<name>=<dir> src:<name>=<dir> label:<name>=<file> …")
	}
	rel, err := filepath.Rel(workRoot, ts.Getenv("WORK")) // script-<name>
	ts.Check(err)
	slug := strings.Trim(nonSlug.ReplaceAllString(strings.ToLower(rel), "-"), "-")
	if suffix != "" {
		slug += "-" + suffix
	}
	component, version := "e2e.test/"+slug, cmp.Or(ts.Getenv("CV_VERSION"), "1.0.0")
	ctx := context.Background()

	resolver, err := urlresolver.New(urlresolver.WithBaseURL(registryHost), urlresolver.WithPlainHTTP(true))
	ts.Check(err)
	repo, err := newoci.NewRepository(newoci.WithResolver(resolver))
	ts.Check(err)

	meta := func(n string) descriptor.ElementMeta {
		return descriptor.ElementMeta{ObjectMeta: descriptor.ObjectMeta{Name: n, Version: version, Labels: labels[n]}}
	}
	localBlob := func(data []byte, mediaType string) *v2.LocalBlob {
		return &v2.LocalBlob{
			Type:           runtime.NewVersionedType(v2.LocalBlobAccessType, v2.LocalBlobAccessTypeVersion),
			LocalReference: digest.FromBytes(data).String(),
			MediaType:      mediaType,
		}
	}

	var sourceRefs []descriptor.SourceRef
	var sources []descriptor.Source
	for _, s := range specs {
		if s.kind != "src" {
			continue
		}
		data := tarDir(ts, ts.MkAbs(s.arg), "", true, nil)
		src := descriptor.Source{ElementMeta: meta(s.name), Type: "directory", Access: localBlob(data, "application/gzip")}
		uploaded, err := repo.AddLocalSource(ctx, component, version, &src, inmemory.New(bytes.NewReader(data)))
		ts.Check(err)
		sources = append(sources, *uploaded)
		sourceRefs = append(sourceRefs, descriptor.SourceRef{IdentitySelector: map[string]string{"name": s.name}})
	}

	var resources []descriptor.Resource
	firstDigest := ""
	for _, s := range specs {
		var res descriptor.Resource
		var data []byte
		switch s.kind {
		case "src":
			continue
		case "image":
			repoPath := "/e2e/" + slug + "-" + s.name
			layer := defaultLayer()
			if s.arg != "" || adds[s.name] != nil {
				dir := ""
				if s.arg != "" {
					dir = ts.MkAbs(s.arg)
				}
				layer = tarDir(ts, dir, "", false, adds[s.name])
			}
			l, err := tarball.LayerFromOpener(func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(layer)), nil },
				tarball.WithMediaType(types.OCIUncompressedLayer))
			ts.Check(err)
			// zot only takes OCI media types
			base := mutate.ConfigMediaType(mutate.MediaType(empty.Image, types.OCIManifestSchema1), types.OCIConfigJSON)
			img, err := mutate.AppendLayers(base, l)
			ts.Check(err)
			ref, err := name.ParseReference(registryHost+repoPath+":1.0.0", name.Insecure)
			ts.Check(err)
			ts.Check(remote.Write(ref, img))
			dig, err := img.Digest()
			ts.Check(err)
			firstDigest = cmp.Or(firstDigest, dig.Hex)
			resources = append(resources, descriptor.Resource{
				ElementMeta: meta(s.name),
				Type:        "ociImage",
				Relation:    descriptor.ExternalRelation,
				SourceRefs:  sourceRefs,
				Access: &accessv1.OCIImage{
					Type:           runtime.NewVersionedType(accessv1.OCIImageType, accessv1.Version),
					ImageReference: registryAlias + repoPath + ":1.0.0@" + dig.String(),
				},
				Digest: &descriptor.Digest{HashAlgorithm: "SHA-256", NormalisationAlgorithm: "ociArtifactDigest/v1", Value: dig.Hex},
			})
			continue
		case "bin":
			b, err := os.ReadFile(ts.MkAbs(s.arg))
			ts.Check(err)
			data = b
			res = descriptor.Resource{ElementMeta: meta(s.name), Type: "executable", Relation: descriptor.LocalRelation, Access: localBlob(data, "application/octet-stream")}
		case "chart":
			data = tarDir(ts, ts.MkAbs(s.arg), filepath.Base(s.arg), true, nil)
			res = descriptor.Resource{ElementMeta: meta(s.name), Type: "helmChart", Relation: descriptor.LocalRelation,
				Access: localBlob(data, "application/vnd.cncf.helm.chart.content.v1.tar+gzip")}
		case "dir":
			data = tarDir(ts, ts.MkAbs(s.arg), "", true, nil)
			res = descriptor.Resource{ElementMeta: meta(s.name), Type: "directory", Relation: descriptor.LocalRelation, Access: localBlob(data, "application/gzip")}
		case "gsbom":
			b, err := os.ReadFile(ts.MkAbs(s.arg))
			ts.Check(err)
			data = b
			format, mediaType := "cyclonedx-1.6", "application/vnd.cyclonedx+json"
			if strings.HasSuffix(s.arg, ".spdx.json") {
				format, mediaType = "spdx-2.3", "application/spdx+json"
			}
			m := meta(s.name)
			m.ExtraIdentity = runtime.Identity{"sbom-format": format}
			m.Labels = append(m.Labels,
				descriptor.Label{Name: "gardener.cloud/sbom/source-image", Value: json.RawMessage(`"` + registryAlias + `/e2e/` + slug + `-` + s.name + `:1.0.0"`)},
				descriptor.Label{Name: "gardener.cloud/sbom", Value: json.RawMessage(`{"data-source":{"tool":"syft"},"format":"` + format + `"}`)})
			res = descriptor.Resource{ElementMeta: m, Type: mediaType, Relation: descriptor.LocalRelation, Access: localBlob(data, mediaType)}
		default:
			ts.Fatalf("cv: unknown kind %q", s.kind)
		}
		uploaded, err := repo.AddLocalResource(ctx, component, version, &res, inmemory.New(bytes.NewReader(data)))
		ts.Check(err)
		resources = append(resources, *uploaded)
	}

	var references []descriptor.Reference
	for i, r := range refs {
		comp, ver, _ := strings.Cut(r, "@")
		references = append(references, descriptor.Reference{ElementMeta: descriptor.ElementMeta{ObjectMeta: descriptor.ObjectMeta{Name: fmt.Sprintf("ref%d", i), Version: ver}}, Component: comp})
	}
	desc := &descriptor.Descriptor{
		Meta: descriptor.Meta{Version: "v2"},
		Component: descriptor.Component{
			ComponentMeta: descriptor.ComponentMeta{ObjectMeta: descriptor.ObjectMeta{Name: component, Version: version}},
			Provider:      descriptor.Provider{Name: "e2e"},
			Resources:     resources, Sources: sources, References: references,
		},
	}
	ts.Check(repo.AddComponentVersion(ctx, desc))

	ts.Setenv("CV", registryHost+"//"+component+":"+version)
	ts.Setenv("COMP", component)
	ts.Setenv("VERSION", version)
	ts.Setenv("DIGEST", firstDigest)
	ts.Setenv("EV", ".ocx/evidence/"+component+"/"+version)
}

// defaultLayer is an image layer with one npm package, which syft, trivy and grype all find.
func defaultLayer() []byte {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	content := `{"name":"left-pad","version":"1.3.0","license":"MIT"}`
	_ = tw.WriteHeader(&tar.Header{Name: "app/node_modules/left-pad/package.json", Mode: 0o644, Size: int64(len(content)), Typeflag: tar.TypeReg})
	_, _ = tw.Write([]byte(content))
	_ = tw.Close()
	return buf.Bytes()
}

// tarDir is the regular files below dir (if any) plus extras (path in the archive -> host file) as a tar
// archive, gzip-compressed if gz, under top if given. Files come sorted and without times, so the same
// files give the same digest; the exec bit is kept.
func tarDir(ts *testscript.TestScript, dir, top string, gz bool, extras map[string]string) []byte {
	files := map[string]string{} // path in the archive -> host file
	if dir != "" {
		ts.Check(filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil || !d.Type().IsRegular() {
				return err
			}
			rel, err := filepath.Rel(dir, p)
			files[filepath.ToSlash(filepath.Join(top, rel))] = p
			return err
		}))
	}
	for p, host := range extras {
		files[filepath.ToSlash(filepath.Join(top, p))] = host
	}
	var buf bytes.Buffer
	var w io.Writer = &buf
	var zw *gzip.Writer
	if gz {
		zw = gzip.NewWriter(&buf)
		w = zw
	}
	tw := tar.NewWriter(w)
	for _, name := range slices.Sorted(maps.Keys(files)) {
		data, err := os.ReadFile(files[name])
		ts.Check(err)
		mode := int64(0o644)
		if info, err := os.Stat(files[name]); err == nil && info.Mode()&0o111 != 0 {
			mode = 0o755
		}
		ts.Check(tw.WriteHeader(&tar.Header{Name: name, Mode: mode, Size: int64(len(data)), Typeflag: tar.TypeReg}))
		_, err = tw.Write(data)
		ts.Check(err)
	}
	ts.Check(tw.Close())
	if zw != nil {
		ts.Check(zw.Close())
	}
	return buf.Bytes()
}
