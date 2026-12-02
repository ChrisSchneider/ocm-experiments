//go:build e2e

// Feature tests for ocx: every tests/<scenario>.txtar is a testscript. Scripts run on the host; `ocx` is the
// binary built from ../cmd/ocx, and the tools it starts are the real upstream containers. A zot registry runs
// in a docker network the tool containers join, so `registry:5000/...` resolves for them.
//
//	make e2e-01      (OCX_E2E=1, docker and network needed; run with -parallel 1 so the vuln DBs download once)
package tests

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rogpeppe/go-internal/testscript"
	"github.com/testcontainers/testcontainers-go"
	tcnetwork "github.com/testcontainers/testcontainers-go/network"
	"github.com/testcontainers/testcontainers-go/wait"
)

const (
	registryAlias = "registry:5000" // the registry as the tool containers see it
	extrasImage   = "ocx-extras:1"
)

var (
	workRoot     string // scripts' work dirs live below it
	ocxBin       string // the ocx binary under test
	registryHost string // zot as seen from the host, e.g. localhost:32768
	networkName  string // the docker network of zot, joined by tool containers
	cacheDir     string // shared tool caches (vuln DBs), kept between runs
	govulnBin    string // the Go binary of fixtures/govuln, built once
)

func TestMain(m *testing.M) {
	if os.Getenv("OCX_E2E") == "" {
		fmt.Println("skipping features: set OCX_E2E=1 (docker and network needed), or run: make e2e-01")
		os.Exit(0)
	}
	stop, err := setup()
	if err != nil {
		stop()
		fmt.Fprintln(os.Stderr, "features setup:", err)
		os.Exit(1)
	}
	code := m.Run()
	stop()
	os.Exit(code)
}

func run(dir string, env []string, name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Dir, cmd.Stdout, cmd.Stderr = dir, os.Stderr, os.Stderr
	cmd.Env = append(os.Environ(), env...)
	return cmd.Run()
}

func setup() (func(), error) {
	ctx := context.Background()
	var cleanups []func()
	stop := func() {
		for i := len(cleanups) - 1; i >= 0; i-- {
			cleanups[i]()
		}
	}
	dir, err := os.MkdirTemp("", "ocx-features-")
	if err != nil {
		return stop, err
	}
	if workRoot, err = filepath.EvalSymlinks(dir); err != nil { // macOS: /var is a symlink
		return stop, err
	}
	cleanups = append(cleanups, func() { _ = os.RemoveAll(workRoot) })
	cacheDir = filepath.Join(os.TempDir(), "ocx-e2e-cache")

	// the binary under test, and the Go binary govulncheck is pointed at
	ocxBin = filepath.Join(workRoot, "bin", "ocx")
	if err := run("", []string{"CGO_ENABLED=0"}, "go", "build", "-o", ocxBin, "../cmd/ocx"); err != nil {
		return stop, fmt.Errorf("building ocx: %w", err)
	}
	govulnBin = filepath.Join(workRoot, "bin", "govuln")
	if err := run("fixtures/govuln", []string{"CGO_ENABLED=0", "GOOS=linux"}, "go", "build", "-o", govulnBin, "."); err != nil {
		return stop, fmt.Errorf("building fixtures/govuln: %w", err)
	}
	// the image of the tools that have no official one, built once and reused
	if run("", nil, "docker", "image", "inspect", extrasImage) != nil {
		if err := run("", nil, "docker", "build", "-q", "-f", "../images/extras.Dockerfile", "-t", extrasImage, "../images"); err != nil {
			return stop, fmt.Errorf("building %s: %w", extrasImage, err)
		}
	}

	net, err := tcnetwork.New(ctx)
	if err != nil {
		return stop, fmt.Errorf("creating network: %w", err)
	}
	networkName = net.Name
	cleanups = append(cleanups, func() { _ = net.Remove(context.Background()) })
	registry, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			// zot: an OCI registry that takes OCI media types and serves the referrers API
			Image:          "ghcr.io/project-zot/zot-minimal:latest",
			ExposedPorts:   []string{"5000/tcp"},
			Networks:       []string{net.Name},
			NetworkAliases: map[string][]string{net.Name: {"registry"}},
			WaitingFor:     wait.ForHTTP("/v2/").WithPort("5000/tcp").WithStartupTimeout(2 * time.Minute),
		},
		Started: true,
	})
	if err != nil {
		return stop, fmt.Errorf("starting registry: %w", err)
	}
	cleanups = append(cleanups, func() { _ = registry.Terminate(context.Background()) })
	port, err := registry.MappedPort(ctx, "5000/tcp")
	if err != nil {
		return stop, err
	}
	registryHost = "localhost:" + port.Port()
	return stop, nil
}

// ocmconfig lets the host (ocx) and the tool containers (via the r.PlainHTTP switches) talk plain HTTP to zot.
func ocmconfig() string {
	return `type: generic.config.ocm.software/v1
configurations:
  - type: http.config.ocm.software/v1alpha1
    hosts:
      ` + registryHost + `:
        plainHTTP: true
      ` + registryAlias + `:
        plainHTTP: true
`
}

// passthrough env of the test process that ocx and docker need.
var passthrough = []string{"PATH", "TMPDIR", "DOCKER_HOST", "DOCKER_CONTEXT", "SSL_CERT_FILE"}

func TestFeatures(t *testing.T) {
	realHome, _ := os.UserHomeDir()
	testscript.Run(t, testscript.Params{
		Dir:         ".",
		WorkdirRoot: workRoot,
		Setup: func(env *testscript.Env) error {
			home := filepath.Join(env.WorkDir, "home")
			if err := os.MkdirAll(home, 0o755); err != nil {
				return err
			}
			if err := os.WriteFile(filepath.Join(home, ".ocmconfig"), []byte(ocmconfig()), 0o644); err != nil {
				return err
			}
			env.Setenv("HOME", home)
			env.Setenv("DOCKER_CONFIG", filepath.Join(realHome, ".docker")) // HOME moved: docker still finds its config and context
			env.Setenv("OCX_CACHE_DIR", cacheDir)
			env.Setenv("OCX_DOCKER_NETWORK", networkName)
			env.Setenv("GOVULN_BIN", govulnBin)
			for _, k := range passthrough {
				if v := os.Getenv(k); v != "" {
					env.Setenv(k, v)
				}
			}
			return nil
		},
		Cmds: map[string]func(*testscript.TestScript, bool, []string){"ocx": cmdOcx, "cv": cmdCV},
	})
}

// ocx args… runs the binary under test in the script's dir, with the script's env.
func cmdOcx(ts *testscript.TestScript, neg bool, args []string) {
	cmd := exec.Command(ocxBin, args...)
	cmd.Dir = ts.MkAbs(".")
	cmd.Stdout, cmd.Stderr = ts.Stdout(), ts.Stderr()
	for _, k := range append([]string{"HOME", "OCX_CACHE_DIR", "OCX_DOCKER_NETWORK", "OCX_NOW", "DOCKER_CONFIG"}, passthrough...) {
		if v := ts.Getenv(k); v != "" {
			cmd.Env = append(cmd.Env, k+"="+v)
		}
	}
	err := cmd.Run()
	var exitErr *exec.ExitError
	switch {
	case errors.As(err, &exitErr):
		if !neg {
			ts.Fatalf("ocx %s exited %d", strings.Join(args, " "), exitErr.ExitCode())
		}
	case err != nil:
		ts.Fatalf("ocx: %v", err)
	case neg:
		ts.Fatalf("ocx %s succeeded, want a failure", strings.Join(args, " "))
	}
}
