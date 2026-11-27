//go:build linux || darwin

package wg

import (
	"errors"
	"net"
	"sync"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/ipc"
	"golang.zx2c4.com/wireguard/tun"
)

// Userspace runs the embedded wireguard-go implementation.
type Userspace struct {
	// UAPI exposes the standard control socket (/var/run/wireguard/<name>.sock)
	// so the reference `wg` tool can inspect the interface.
	UAPI bool
}

// Name implements Backend.
func (Userspace) Name() string { return "userspace" }

type userspaceDevice struct {
	name string
	dev  *device.Device
	uapi net.Listener
	once sync.Once
	mu   sync.Mutex
	// port is the listen port last configured. wireguard-go reports 0 in its
	// UAPI answer when one address family (e.g. IPv6) is unavailable even
	// though the socket is bound, so the configured value is remembered.
	port int
}

// Open creates the TUN device. On macOS pass "utun" to get the next free
// utun interface; Name() returns the real name.
func (u Userspace) Open(name string, mtu int) (Device, error) {
	t, err := tun.CreateTUN(name, mtu)
	if err != nil {
		return nil, err
	}
	real, err := t.Name()
	if err != nil {
		t.Close()
		return nil, err
	}
	logger := device.NewLogger(device.LogLevelError, "wireguard("+real+") ")
	d := device.NewDevice(t, conn.NewDefaultBind(), logger)
	ud := &userspaceDevice{name: real, dev: d}
	if u.UAPI {
		f, err := ipc.UAPIOpen(real)
		if err == nil {
			l, err := ipc.UAPIListen(real, f)
			if err == nil {
				ud.uapi = l
				go func() {
					for {
						c, err := l.Accept()
						if err != nil {
							return
						}
						go d.IpcHandle(c)
					}
				}()
			}
		}
	}
	if err := d.Up(); err != nil {
		ud.Close()
		return nil, err
	}
	return ud, nil
}

func (d *userspaceDevice) Name() string { return d.name }

func (d *userspaceDevice) Stats() (DeviceStats, error) {
	s, err := d.dev.IpcGet()
	if err != nil {
		return DeviceStats{}, err
	}
	return ParseUAPI(s)
}

func (d *userspaceDevice) Configure(cfg DeviceConfig) error {
	if cfg.PrivateKey.IsZero() {
		return errors.New("no private key")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	cur, err := d.Stats()
	if err != nil {
		return err
	}
	if cur.ListenPort == 0 {
		cur.ListenPort = d.port
	}
	if err := d.dev.IpcSet(BuildUAPI(cur, cfg)); err != nil {
		return err
	}
	if cfg.ListenPort != 0 {
		d.port = cfg.ListenPort
	}
	return nil
}

func (d *userspaceDevice) Close() error {
	d.once.Do(func() {
		if d.uapi != nil {
			d.uapi.Close()
		}
		d.dev.Close()
	})
	return nil
}
