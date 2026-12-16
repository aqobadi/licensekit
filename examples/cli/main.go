// Command licensekit-cli is a minimal LicenseKit integration for a command-line app.
//
//	licensekit-cli                      show the license status
//	licensekit-cli activate KEY         activate this computer online with a license key
//	licensekit-cli move KEY             move the license here from the computer it is set up on
//	licensekit-cli apply CODE|FILE      apply a renewal code or a .license file (offline)
//	licensekit-cli request KEY FILE     save a request file for a computer without internet
//	licensekit-cli checkin              pick up a renewal now (long-running apps do it daily by themselves)
//	licensekit-cli deactivate           give the license back so another computer can use the key
//
// The publisher keys come with LicenseKit. To try it against a development
// Manager (make dev), point the build at that Manager's keys:
//
//	go build -ldflags "-X github.com/aqobadi/licensekit.publisher=$(cat publisher-value.txt)" .
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/aqobadi/licensekit"
)

// serverURL is the Manager's activation address. Real apps write their own
// here; LICENSEKIT_SERVER_URL overrides it.
const serverURL = "http://127.0.0.1:47820"

func main() {
	lic, err := licensekit.Open("example-app", licensekit.Options{ServerURL: serverURL,
		StateDir: os.Getenv("EXAMPLE_STATE_DIR"), DeviceID: os.Getenv("EXAMPLE_DEVICE_ID")})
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
	case "apply":
		input := args[1]
		if b, ferr := os.ReadFile(input); ferr == nil {
			input = string(b)
		}
		err = lic.Apply(input)
	case "request":
		var content []byte
		if _, content, err = lic.RequestFile(args[1]); err == nil {
			err = os.WriteFile(args[2], content, 0o644)
			fmt.Println("Saved", args[2], "- open", serverURL+"/activate", "on any device with internet, then apply the .license file you get.")
		}
	case "deactivate":
		err = lic.Deactivate(ctx)
	case "":
	default:
		err = errors.New("usage: licensekit-cli [activate KEY | move KEY | apply CODE|FILE | request KEY FILE | checkin | deactivate]")
	}
	if err != nil {
		fail(err)
	}
	s := lic.Status()
	fmt.Println(s.Message)
	if s.Moved {
		fmt.Println("This license moved to another computer; it works here until it expires.")
	}
	if s.State != licensekit.Active {
		os.Exit(1)
	}
	if !s.Perpetual && s.DaysLeft <= 30 {
		fmt.Printf("Your license ends in %d days. Enter a renewal code with: licensekit-cli apply CODE\n", s.DaysLeft)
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
