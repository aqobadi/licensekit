// Command licensekit-cli is a minimal LicenseKit integration for a command-line app.
//
//	licensekit-cli                  show the license status
//	licensekit-cli activate KEY     activate this computer with a license key
//	licensekit-cli move KEY         move the license here from the computer it is set up on
//	licensekit-cli checkin          pick up a renewal now (long-running apps do it daily by themselves)
//
// To try it, create a product in a Zurvan App Manager and replace the block
// in main with the one from the product's page.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/aqobadi/licensekit"
)

func main() {
	// The block from the product's page in Zurvan App Manager. (This key is
	// the public test key from PROTOCOL.md; no real Manager has it.)
	lic, err := licensekit.Open(licensekit.Config{
		Product:   "example-app",
		Key:       "zk1-WG0YZTHQC1SG034JBJAH7KVTY115JFK0NVEWVWGHK0J0S3TPG7J0",
		ServerURL: "http://127.0.0.1:47820",
		// Optional: where the license is saved, and a device ID in containers.
		StateDir: os.Getenv("EXAMPLE_STATE_DIR"),
		DeviceID: os.Getenv("EXAMPLE_DEVICE_ID"),
	})
	if err != nil {
		fail(err)
	}
	defer lic.Close()
	ctx := context.Background()
	args := append(os.Args[1:], "", "")
	switch args[0] {
	case "activate":
		err = lic.Activate(ctx, args[1])
		if le, ok := errors.AsType[*licensekit.Error](err); ok && le.Kind == licensekit.KeyInUse {
			fmt.Fprintln(os.Stderr, "To move it here, run: licensekit-cli move KEY")
		}
	case "move":
		err = lic.MoveHere(ctx, args[1])
	case "checkin":
		err = lic.CheckIn(ctx)
	case "":
	default:
		err = errors.New("usage: licensekit-cli [activate KEY | move KEY | checkin]")
	}
	if err != nil {
		fail(err)
	}
	s := lic.Status()
	fmt.Println(s.Message)
	switch {
	case s.Moved:
		fmt.Println("This license moved to another computer; it works here until it ends.")
	case s.Canceled:
		fmt.Println("This license was canceled; it works here until it ends.")
	}
	if s.State != licensekit.Active {
		os.Exit(1)
	}
	if !s.Perpetual && s.DaysLeft <= 30 {
		fmt.Printf("Your license ends in %d days. Contact us to renew; it arrives by itself when you're online.\n", s.DaysLeft)
	}
	if len(s.Entitlements) > 0 {
		fmt.Println("Features:", strings.Join(s.Entitlements, ", "))
	}
}

// fail prints the customer-safe message and exits.
func fail(err error) {
	if le, ok := errors.AsType[*licensekit.Error](err); ok {
		fmt.Fprintln(os.Stderr, le.Message)
	} else {
		fmt.Fprintln(os.Stderr, err)
	}
	os.Exit(1)
}
