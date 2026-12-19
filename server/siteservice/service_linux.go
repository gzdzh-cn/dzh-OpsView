//go:build linux

// Package siteservice serves one immutable OpsView release on an operator-owned socket.
package siteservice

import (
	"context"
	"errors"
	"flag"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"opsview/internal/saasruntime"
)

// Run serves the release selected by the executor.
func Run(args []string) error {
	flags := flag.NewFlagSet("serve-site", flag.ContinueOnError)
	directory := flags.String("site-directory", "", "Installed directory for one managed site")
	manifest := flags.String("manifest", "", "Verified release manifest SHA-256")
	socketDir := flags.String("socket-directory", "", "Operator-owned directory of this revision's private socket")
	group := flags.Int("socket-group", -1, "Optional Nginx group ID for connecting to the private socket")
	localCredentials := flags.Bool("relay-local-credentials", false, "Use the root-owned per-site credential directory instead of systemd LoadCredential")
	relay := flags.Bool("relay-messages", false, "Run the independent site-scoped message relay")
	mysqlMessages := flags.Bool("mysql-messages", false, "Use the site's systemd MySQL message credential")
	liveMessages := flags.String("mysql-messages-config", "", "Read the rotating credential for this site's dedicated MySQL store")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected argument")
	}
	var open saasruntime.MessageStoreOpener
	if *mysqlMessages && *liveMessages != "" {
		return errors.New("only one site message credential may be selected")
	}
	if *liveMessages != "" {
		var err error
		open, err = saasruntime.LiveMySQLMessageOpener(*liveMessages)
		if err != nil {
			return errors.New("cannot read the site's private MySQL message credential")
		}
	}
	if *mysqlMessages {
		var err error
		open, err = saasruntime.ReadMySQLMessageCredential(os.Getenv("CREDENTIALS_DIRECTORY"))
		if err != nil {
			return errors.New("cannot read the site's MySQL message credential")
		}
	}
	if *relay {
		if *manifest != "" || *socketDir != "" || *group != -1 {
			return errors.New("message relay does not expose a visitor socket")
		}
		return runMessageRelay(*directory, *localCredentials, open)
	}
	if *localCredentials {
		return errors.New("local relay credentials require relay mode")
	}
	return run(*directory, *manifest, *socketDir, *group, open)
}

func run(directory, manifest, socketDir string, socketGroup int, open saasruntime.MessageStoreOpener) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	app, err := saasruntime.OpenLocalReleaseWithPlatform(ctx, directory, manifest, open, func() (saasruntime.MessageRelayConfig, error) {
		credentials, err := localRelayDirectory(directory)
		if err != nil {
			return saasruntime.MessageRelayConfig{}, err
		}
		return readRelayCredentials(credentials, true)
	})
	if err != nil {
		return err
	}
	defer app.Close()
	socket, releaseSocket, err := listen(socketDir, socketGroup)
	if err != nil {
		return err
	}
	defer releaseSocket()
	reload := make(chan os.Signal, 1)
	signal.Notify(reload, syscall.SIGHUP)
	defer signal.Stop(reload)
	server := &http.Server{Handler: app, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 55 * time.Second, IdleTimeout: 20 * time.Second, MaxHeaderBytes: 16 << 10}
	done := make(chan error, 1)
	go func() { done <- server.Serve(socket) }()
	prepareCtx, cancelPrepare := context.WithCancel(ctx)
	prepared := make(chan struct{})
	go func() {
		defer close(prepared)
		app.PrepareHome(prepareCtx)
	}()
	defer func() {
		cancelPrepare()
		<-prepared
	}()
	for {
		select {
		case <-reload:
			if err := app.ReloadPolicy(); err != nil {
				log.Print("local policy reload rejected; access will be rechecked on each request")
			}
		case <-ctx.Done():
			shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			err := server.Shutdown(shutdown)
			cancel()
			if err != nil {
				_ = server.Close()
			}
			<-done
			return err
		case err := <-done:
			return err
		}
	}
}

func listen(dir string, group int) (*net.UnixListener, func(), error) {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || group < -1 {
		return nil, nil, errors.New("invalid private socket configuration")
	}
	before, err := os.Lstat(dir)
	if err != nil || !before.IsDir() || before.Mode().Perm()&0022 != 0 {
		return nil, nil, errors.New("unprotected socket directory")
	}
	dirFD, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	defer unix.Close(dirFD)
	fd, err := unix.Openat(dirFD, "instance.lock", unix.O_CREAT|unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0600)
	if err != nil {
		return nil, nil, err
	}
	unlock := func() { _ = unix.Close(fd) }
	fail := func(err error) (*net.UnixListener, func(), error) { unlock(); return nil, nil, err }
	var info unix.Stat_t
	if err := unix.Fstat(fd, &info); err != nil || info.Mode&unix.S_IFMT != unix.S_IFREG || info.Mode&0077 != 0 {
		return fail(errors.New("unprotected socket lock"))
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return fail(errors.New("site socket is already running"))
	}
	name := filepath.Join(dir, "site.sock")
	if st, err := os.Lstat(name); err == nil {
		if st.Mode()&os.ModeSocket == 0 {
			return fail(errors.New("socket path is occupied"))
		}
		// Only the process holding the persistent lock can remove stale sockets.
		if err := os.Remove(name); err != nil {
			return fail(err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fail(err)
	}
	// Restrict creation before chmod/chown; this program does not create
	// other files concurrently while binding.
	previous := unix.Umask(0077)
	socket, err := net.ListenUnix("unix", &net.UnixAddr{Name: name, Net: "unix"})
	unix.Umask(previous)
	if err != nil {
		return fail(err)
	}
	release := func() { _ = socket.Close(); unlock() }
	if group >= 0 {
		if info, err := os.Lstat(name); err != nil || info.Sys().(*syscall.Stat_t).Gid != uint32(group) {
			release()
			return nil, nil, errors.New("private socket did not inherit the Nginx group")
		}
		if err := os.Chmod(name, 0660); err != nil {
			release()
			return nil, nil, err
		}
	}
	return socket, release, nil
}
