package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"miniacs/tests/simulator"
)

func main() {
	urlStr := flag.String("url", "http://127.0.0.1:7547/", "MiniACS CWMP endpoint URL")
	model := flag.String("model", "tr181", "Data model: tr098 or tr181")
	ns := flag.String("ns", "urn:dslforum-org:cwmp-1-2", "CWMP XML namespace")
	serial := flag.String("serial", "SIM-CPE-001", "Device serial number")
	events := flag.String("events", "0 BOOTSTRAP,1 BOOT", "Comma-separated Inform event codes")
	readOnlyURL := flag.Bool("readonly-url", false, "Simulate non-writable ManagementServer.URL")
	spvStatus := flag.Int("spv-status", 0, "SetParameterValuesResponse Status (0 or 1)")
	faultCode := flag.Int("fault", 0, "Inject CWMP fault code on SetParameterValues")
	dropAfter := flag.Int("drop-after", 0, "Abort session after N HTTP round-trips")
	noCookies := flag.Bool("no-cookies", false, "Disable HTTP cookie jar")
	flag.Parse()

	var evList []string
	for _, s := range strings.Split(*events, ",") {
		if t := strings.TrimSpace(s); t != "" {
			evList = append(evList, t)
		}
	}

	cpe := simulator.New(simulator.Options{
		URL:             *urlStr,
		Model:           *model,
		CWMPNamespace:   *ns,
		SerialNumber:    *serial,
		Events:          evList,
		ReadOnlyURL:     *readOnlyURL,
		SPVStatus:       *spvStatus,
		InjectFaultCode: *faultCode,
		DropAfter:       *dropAfter,
		NoCookies:       *noCookies,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	res, err := cpe.RunSession(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "cpesim session failed: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("cpesim done: exchanges=%d rpcs=%v terminated=%v dropped=%v\n",
		res.Exchanges, res.RPCsSeen, res.Terminated, res.Dropped)
}
