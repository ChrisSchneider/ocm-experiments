package ocx

import (
	"context"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"syscall"
)

// Job is a command ready to run: staged inputs in, /out for results.
type Job struct {
	Tool       string
	Image      string
	Entrypoint string
	Args       []string
	Env        map[string]string
	Network    bool
	In         map[string]string // host file or dir -> path in the container, mounted read-only
	Out        string            // host dir mounted at /out
	Stdout     string            // host file that receives the tool's stdout, "" to treat it as log
}

// Runner runs a Job. Docker is the local runner; a Kubernetes runner would take the same Job.
type Runner interface {
	Run(ctx context.Context, j Job, log io.Writer) error
	// Command is the exact command line Run would execute, for --dry-run.
	Command(j Job) []string
}

// Docker runs jobs with `docker run` in a minimal sandbox: read-only root, no capabilities, no network
// unless the tool needs it, the caller's uid, and only /in (read-only), /out and a cache mounted.
type Docker struct {
	CacheDir string // per-tool caches (vuln DBs, scanned layers) live below it; default: the user cache dir
	Network  string // docker network for tools that need the network; default: the bridge. Tests put it next to their registry
}

// DockerFromEnv is Docker with OCX_CACHE_DIR and OCX_DOCKER_NETWORK applied.
func DockerFromEnv() Docker {
	return Docker{CacheDir: os.Getenv("OCX_CACHE_DIR"), Network: os.Getenv("OCX_DOCKER_NETWORK")}
}

func (d Docker) cache(tool string) string {
	base := d.CacheDir
	if base == "" {
		c, err := os.UserCacheDir()
		if err != nil {
			c = os.TempDir()
		}
		base = filepath.Join(c, "ocx")
	}
	return filepath.Join(base, tool)
}

func (d Docker) Command(j Job) []string {
	cmd := []string{"docker", "run", "--rm", "--read-only", "--tmpfs", "/tmp:rw,mode=1777", "--cap-drop", "ALL",
		"--security-opt", "no-new-privileges", "--user", fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid())}
	switch {
	case !j.Network:
		cmd = append(cmd, "--network", "none")
	case d.Network != "":
		cmd = append(cmd, "--network", d.Network)
	}
	if j.Entrypoint != "" {
		cmd = append(cmd, "--entrypoint", j.Entrypoint)
	}
	// Tools cache what they download (vuln DBs, layers) under XDG_CACHE_HOME.
	env := map[string]string{"HOME": "/tmp", "XDG_CACHE_HOME": "/cache"}
	maps.Copy(env, j.Env)
	for _, k := range slices.Sorted(maps.Keys(env)) {
		cmd = append(cmd, "-e", k+"="+env[k])
	}
	cmd = append(cmd, "-v", d.cache(j.Tool)+":/cache")
	for _, host := range slices.Sorted(maps.Keys(j.In)) {
		cmd = append(cmd, "-v", host+":"+j.In[host]+":ro")
	}
	cmd = append(cmd, "-v", j.Out+":/out", j.Image)
	return append(cmd, j.Args...)
}

func (d Docker) Run(ctx context.Context, j Job, log io.Writer) error {
	if err := os.MkdirAll(d.cache(j.Tool), 0o755); err != nil { // docker would create it root-owned
		return err
	}
	// One run of a tool at a time per cache, across processes: tools lock their DB badly or not at all.
	// shortcut: a flock on unix, serializing all runs of a tool; shard the cache per run if that becomes the bottleneck.
	lock, err := os.OpenFile(d.cache(j.Tool)+".lock", os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN) //nolint:errcheck // closing the file releases the lock anyway
	argv := d.Command(j)
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...) //nolint:gosec // argv is built from a planned Job, never a shell string
	cmd.Stdout, cmd.Stderr = log, log
	if j.Stdout != "" {
		f, err := os.Create(j.Stdout)
		if err != nil {
			return err
		}
		defer f.Close()
		cmd.Stdout = f
	}
	return cmd.Run()
}
