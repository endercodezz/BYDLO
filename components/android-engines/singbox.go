package main

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"os"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/service"
	"golang.org/x/sys/unix"
)

func startSingBox(config string, tunFd int, log logSink, cancelled func() bool) (io.Closer, error) {
	ctx := include.Context(context.Background())
	ctx = service.ContextWith[adapter.PlatformInterface](ctx, vpnService{tunFd})
	options, err := json.UnmarshalExtendedContext[option.Options](ctx, []byte(config))
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	instance, err := box.New(box.Options{Context: ctx, Options: options})
	if err != nil {
		cancel()
		return nil, err
	}
	running := &singBox{instance, cancel}
	if err := instance.Start(); err != nil {
		running.Close()
		return nil, err
	}
	for _, endpoint := range instance.Endpoint().Endpoints() {
		if vpn, ok := endpoint.(adapter.OpenVPNEndpoint); ok {
			if err := waitOpenVPN(ctx, vpn, cancelled); err != nil {
				running.Close()
				return nil, err
			}
			go watchOpenVPN(ctx, vpn, log)
		}
	}
	return running, nil
}

// Includes the search for a working server when the profile names several.
const openVPNTimeout = 45 * time.Second

// waitOpenVPN waits for the tunnel: sing-box itself reports success before it contacts the
// server, so a wrong password would look like a connection.
func waitOpenVPN(ctx context.Context, vpn adapter.OpenVPNEndpoint, cancelled func() bool) error {
	ctx, cancel := context.WithTimeout(ctx, openVPNTimeout)
	defer cancel()
	// Only poll during the initial handshake. The running service sleeps on events.
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		if cancelled() {
			return context.Canceled
		}
		// Take the channel before the state, so no change is missed.
		updated := vpn.StatusUpdated()
		status := vpn.OpenVPNStatus()
		switch status.State {
		case adapter.OpenVPNStateConnected:
			return nil
		case adapter.OpenVPNStateError:
			return errors.New(status.Error)
		case adapter.OpenVPNStateAuthPending:
			return errors.New("OpenVPN: the server asks for interactive authentication")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-updated:
		case <-tick.C:
			// The data channel becomes ready without a status update.
		}
	}
}

// watchOpenVPN reports a connection that sing-box will not restore. It retries other failures.
func watchOpenVPN(ctx context.Context, vpn adapter.OpenVPNEndpoint, log logSink) {
	for {
		updated := vpn.StatusUpdated()
		state := vpn.OpenVPNStatus().State
		if ctx.Err() != nil {
			return
		}
		if state == adapter.OpenVPNStateError || state == adapter.OpenVPNStateAuthPending {
			log("stopped")
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-updated:
		}
	}
}

type singBox struct {
	instance *box.Box
	cancel   context.CancelFunc
}

func (s *singBox) Close() error {
	defer s.cancel()
	return s.instance.Close()
}

// vpnService gives sing-box the TUN device that Android has already configured. Addresses,
// routes, DNS and excluded apps belong to VpnService.Builder, so everything else is off.
type vpnService struct{ tunFd int }

func (v vpnService) OpenInterface(options *tun.Options, _ option.TunPlatformOptions) (tun.Tun, error) {
	if v.tunFd == noTun {
		return nil, errInvalid
	}
	request, err := unix.NewIfreq("")
	if err != nil {
		return nil, err
	}
	if err := unix.IoctlIfreq(v.tunFd, unix.TUNGETIFF, request); err != nil {
		return nil, err
	}
	fd, err := duplicate(v.tunFd)
	if err != nil {
		return nil, err
	}
	options.Name = request.Name()
	options.FileDescriptor = fd
	device, err := tun.New(*options)
	if err != nil {
		unix.Close(fd)
		return nil, err
	}
	return device, nil
}

// No monitor: Android forbids apps to watch netlink, and the app itself is outside the VPN.
// sing-box treats a nil monitor as "unsupported here" and leaves the choice of network to
// the system. A monitor without an interface would pause all connections instead.
func (vpnService) UsePlatformDefaultInterfaceMonitor() bool { return true }
func (vpnService) CreateDefaultInterfaceMonitor(logger.Logger) tun.DefaultInterfaceMonitor {
	return nil
}

// These two are on only to keep sing-box from reading netlink and /proc, which fails here.
func (vpnService) UsePlatformNetworkInterfaces() bool                     { return true }
func (vpnService) NetworkInterfaces() ([]adapter.NetworkInterface, error) { return nil, nil }
func (vpnService) UsePlatformConnectionOwnerFinder() bool                 { return true }
func (vpnService) FindConnectionOwner(*adapter.FindConnectionOwnerRequest) (*adapter.ConnectionOwner, error) {
	return nil, os.ErrInvalid
}

func (vpnService) Initialize(adapter.NetworkManager) error                   { return nil }
func (vpnService) UsePlatformInterface() bool                                { return true }
func (vpnService) ProcessPlatformOptions(option.TunPlatformOptions) error    { return nil }
func (vpnService) UsePlatformAutoDetectInterfaceControl() bool               { return false }
func (vpnService) AutoDetectInterfaceControl(int) error                      { return nil }
func (vpnService) UnderNetworkExtension() bool                               { return false }
func (vpnService) UnderAppStore() bool                                       { return false }
func (vpnService) NetworkExtensionIncludeAllNetworks() bool                  { return false }
func (vpnService) ClearDNSCache()                                            {}
func (vpnService) RequestPermissionForWIFIState() error                      { return nil }
func (vpnService) ReadWIFIState(context.Context) adapter.WIFIState           { return adapter.WIFIState{} }
func (vpnService) UsePlatformWIFIMonitor() bool                              { return true }
func (vpnService) UsePlatformNotification() bool                             { return false }
func (vpnService) SendNotification(*adapter.Notification) error              { return nil }
func (vpnService) CancelNotification(string, int32) error                    { return nil }
func (vpnService) MyInterfaceAddress() []netip.Addr                          { return nil }
func (vpnService) UsePlatformNeighborResolver() bool                         { return false }
func (vpnService) StartNeighborMonitor(adapter.NeighborUpdateListener) error { return os.ErrInvalid }
func (vpnService) CloseNeighborMonitor(adapter.NeighborUpdateListener) error { return nil }
func (vpnService) UsePlatformShell() bool                                    { return false }
func (vpnService) CheckPlatformShell() error                                 { return os.ErrInvalid }
func (vpnService) LookupUser(string) (*adapter.PlatformUser, error)          { return nil, os.ErrInvalid }
func (vpnService) LookupSFTPServer() (string, error)                         { return "", os.ErrInvalid }
func (vpnService) ReadSystemSSHHostKey() ([]byte, error)                     { return nil, os.ErrInvalid }
func (vpnService) TailscaleHostname() string                                 { return "" }
func (vpnService) UsePlatformBridge() bool                                   { return false }
func (vpnService) CreateBridge(adapter.BridgeOptions) (adapter.BridgeSession, error) {
	return nil, os.ErrInvalid
}
func (vpnService) OpenShellSession(*adapter.PlatformUser, string, []string, string, int32, int32) (adapter.ShellSession, error) {
	return nil, os.ErrInvalid
}
