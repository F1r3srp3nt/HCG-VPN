// Command rawpeer is an acceptance-test tool: it creates a bare userspace
// WireGuard interface (with the standard control socket) that the test then
// configures by hand with `wg` to impersonate an unauthorized device. It is
// not part of any product build.
package main

import (
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/f1r3srp3nt/hcg-vpn/internal/wg"
)

func main() {
	name := flag.String("interface", "hcgr0", "interface name")
	flag.Parse()
	dev, err := wg.Userspace{UAPI: true}.Open(*name, 1420)
	if err != nil {
		log.Fatal(err)
	}
	defer dev.Close()
	log.Printf("raw WireGuard interface %s ready", dev.Name())
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	<-sig
}
