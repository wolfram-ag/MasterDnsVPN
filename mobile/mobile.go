// Package mobile exposes gomobile-compatible Android bindings for MasterDnsVPN.
package mobile

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"masterdnsvpn-go/internal/client"
	"masterdnsvpn-go/internal/config"
)

// Protector receives raw socket file descriptors before connect/bind so Android
// VpnService.protect(fd) keeps upstream DNS packets outside the TUN interface.
type Protector interface {
	Protect(fd int) bool
}

var (
	mu      sync.Mutex
	running bool
	cancel  context.CancelFunc
	doneCh  chan struct{}
)

// Start boots the MasterDnsVPN client from an in-memory JSON configuration
// string and runs it until Stop() is called or the tunnel exits.
func Start(configJSON string, protector Protector) error {
	mu.Lock()
	if running {
		mu.Unlock()
		return errors.New("masterdns already running")
	}

	cfg, err := config.LoadClientConfigFromJSONBytesWithOverrides(
		[]byte(configJSON),
		"<mobile>",
		config.ClientConfigOverrides{},
	)
	if err != nil {
		mu.Unlock()
		return fmt.Errorf("load masterdns config: %w", err)
	}
	// Never persist ranked resolvers or DNS cache to disk from the mobile bridge.
	cfg.AutoSaveRankedResolvers = false
	cfg.LocalDNSCachePersist = false
	if protector != nil {
		cfg.ProtectFunc = func(fd uintptr) error {
			if !protector.Protect(int(fd)) {
				return fmt.Errorf("VpnService.protect(%d) returned false", fd)
			}
			return nil
		}
	}

	app, err := client.BootstrapLoadedConfig(cfg, "")
	if err != nil {
		mu.Unlock()
		return fmt.Errorf("bootstrap masterdns: %w", err)
	}

	ctx, cancelFn := context.WithCancel(context.Background())
	done := make(chan struct{})
	running = true
	cancel = cancelFn
	doneCh = done
	mu.Unlock()

	go func() {
		defer func() {
			mu.Lock()
			running = false
			cancel = nil
			doneCh = nil
			mu.Unlock()
			close(done)
		}()
		_ = app.Run(ctx)
	}()

	return nil
}

// Stop cancels the running MasterDnsVPN client and waits for shutdown.
func Stop() error {
	mu.Lock()
	cancelFn := cancel
	done := doneCh
	mu.Unlock()

	if cancelFn != nil {
		cancelFn()
	}
	if done != nil {
		<-done
	}
	return nil
}

// IsRunning reports whether the MasterDnsVPN client loop is currently active.
func IsRunning() bool {
	mu.Lock()
	defer mu.Unlock()
	return running
}
