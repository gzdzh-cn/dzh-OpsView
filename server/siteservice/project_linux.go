//go:build linux

package siteservice

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"opsview/internal/saasruntime"
)

const (
	Executable = "site-state/bin/current/cms-site"
	ConfigPath = "site-state/config/site.json"
)

// ProjectConfig is written by the executor, never by the site account. A
// versioned registration uses the existing release policy and relay checks.
type ProjectConfig struct {
	Root            string          `json:"root"`
	Directory       string          `json:"directory,omitempty"`
	Manifest        string          `json:"manifest,omitempty"`
	SocketDirectory string          `json:"socket_directory"`
	SocketGroup     int             `json:"socket_group"`
	Messages        string          `json:"mysql_messages_config,omitempty"`
	Replica         json.RawMessage `json:"replica,omitempty"`
}

func ServeProject(open func(context.Context, ProjectConfig) (http.Handler, func(), error)) error {
	root, err := os.Getwd()
	if err != nil || !saasruntime.ValidSiteProjectRoot(root) {
		return errors.New("invalid site working directory")
	}
	exe, err := os.Executable()
	if err != nil || exe != filepath.Join(root, Executable) {
		return errors.New("incorrect managed site executable")
	}
	filename := filepath.Join(root, ConfigPath)
	resolved, err := filepath.EvalSymlinks(filename)
	if err != nil || resolved != filename {
		return errors.New("invalid site configuration path")
	}
	st, err := os.Lstat(filename)
	if err != nil || !st.Mode().IsRegular() || st.Size() > 65536 || st.Mode().Perm()&0027 != 0 || st.Sys().(*syscall.Stat_t).Uid != 0 {
		return errors.New("unprotected site configuration")
	}
	raw, err := os.ReadFile(filename)
	var cfg ProjectConfig
	if err != nil || json.Unmarshal(raw, &cfg) != nil || cfg.Root != root {
		return errors.New("site configuration binding mismatch")
	}
	if len(cfg.Replica) == 0 {
		var store saasruntime.MessageStoreOpener
		if cfg.Messages != "" {
			store, err = saasruntime.LiveMySQLMessageOpener(cfg.Messages)
			if err != nil {
				return err
			}
		}
		return run(cfg.Directory, cfg.Manifest, cfg.SocketDirectory, cfg.SocketGroup, store)
	}
	if open == nil || cfg.Directory != "" || cfg.Manifest != "" || cfg.Messages != "" || cfg.SocketDirectory != filepath.Join(root, "site-state/socket") {
		return errors.New("invalid replica configuration")
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	handler, closeSite, err := open(ctx, cfg)
	if err != nil {
		return err
	}
	defer closeSite()
	socket, release, err := listen(cfg.SocketDirectory, cfg.SocketGroup)
	if err != nil {
		return err
	}
	defer release()
	if control, ok := handler.(interface{ Control() http.Handler }); ok {
		private, unlock, err := listen(filepath.Join(cfg.SocketDirectory, "control"), cfg.SocketGroup)
		if err != nil {
			return err
		}
		defer unlock()
		api := http.Server{Handler: control.Control(), ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 60 * time.Second, WriteTimeout: 10 * time.Minute, IdleTimeout: 10 * time.Second}
		defer api.Close()
		go func() {
			if err := api.Serve(private); err != nil && !errors.Is(err, http.ErrServerClosed) {
				stop()
			}
		}()
	}
	srv := http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 55 * time.Second, IdleTimeout: 20 * time.Second, MaxHeaderBytes: 16 << 10}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(socket) }()
	select {
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdown); err != nil {
			return srv.Close()
		}
		return nil
	case err := <-done:
		return err
	}
}
