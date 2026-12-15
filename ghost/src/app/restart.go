package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/exit"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/intent"
)

// bootTimes is how long a node's boot took, stage by stage, in milliseconds,
// as its status gives them.
type bootTimes struct {
	// Stopping is how long the run before took to stop, or zero when it did
	// not end in a restart GoHost made.
	Stopping int64 `json:"stopping_ms,omitempty"`
	Kernel   int64 `json:"kernel_ms"`
	Disk     int64 `json:"disk_ms"`
	App      int64 `json:"app_ms"`
	API      int64 `json:"api_ms"`
}

// ready is how long after the kernel started the node's deploy API was
// ready.
func (b bootTimes) ready() int64 {
	return b.Kernel + b.Disk + b.App + b.API
}

// nodeRestartDelay is how long a node waits after agreeing to restart before
// it starts to stop, so that its answer reaches ghost.
const nodeRestartDelay = 250 * time.Millisecond

// restartTimes is how long one restart took, in milliseconds.
type restartTimes struct {
	// Total is from the node agreeing to restart to its deploy API being
	// ready again.
	Total int64 `json:"total_ms"`
	// BeforeKernel is the time between the node stopping and its new kernel
	// starting: the firmware, GRUB and loading the boot files. ghost works it
	// out from the rest, so it is out by the time a request takes.
	BeforeKernel int64 `json:"before_kernel_ms"`
	bootTimes
}

// measureRestart works out how long a node took to restart. elapsed is from
// the node agreeing to restart to its answer with the status after.
func measureRestart(elapsed time.Duration, after deployStatus) restartTimes {
	boot, uptime := after.Boot, after.UptimeMS
	// The node answered some time after its deploy API was ready.
	total := elapsed.Milliseconds() - (uptime - boot.ready())
	before := total - nodeRestartDelay.Milliseconds() - boot.Stopping - boot.ready()
	return restartTimes{Total: total, BeforeKernel: max(before, 0), bootTimes: boot}
}

// String gives the times for a person to read.
func (t restartTimes) String() string {
	var stages []string
	if t.Stopping != 0 {
		stages = append(stages, fmt.Sprintf("stopping %.1fs", seconds(t.Stopping)),
			fmt.Sprintf("firmware and GRUB about %.1fs", seconds(t.BeforeKernel)))
	}
	stages = append(stages, fmt.Sprintf("kernel and DHCP %.1fs", seconds(t.Kernel)), fmt.Sprintf("disk %.1fs", seconds(t.Disk)),
		fmt.Sprintf("settings and app %.1fs", seconds(t.App)), fmt.Sprintf("deploy API %.1fs", seconds(t.API)))
	return fmt.Sprintf("back in %.1fs: %s", seconds(t.Total), strings.Join(stages, ", "))
}

func seconds(milliseconds int64) float64 {
	return float64(milliseconds) / 1000
}

// restartResult is what ghost restart reports for one host.
type restartResult struct {
	Host  string       `json:"host"`
	Times restartTimes `json:"times"`
}

// restartPoll is how often ghost asks a restarting node for its status,
// each time on a new connection, of which the node allows one address a few
// in a minute. The first question waits twice as long.
var restartPoll = time.Second

// restart restarts each host in turn, waits for it to come back running the
// release it ran, and says how long it took. It stops at the first host
// that fails.
func restart(dir string, app config.App, options deployOptions) error {
	if app.Background() {
		return exit.Usage(fmt.Errorf("run ghost restart from the folder of the node's app, not of a %s", app.What()))
	}
	names, err := targetHosts(app, options.host)
	if err != nil {
		return err
	}
	if options.timeout <= 0 {
		return exit.Usage(fmt.Errorf("--timeout must be positive"))
	}
	var results []restartResult
	var restartErr error
	for _, host := range names {
		result, err := restartHost(dir, app, host, options)
		if err != nil {
			restartErr = fmt.Errorf("%s: %w", host, err)
			break
		}
		results = append(results, result)
		if !options.asJSON {
			fmt.Printf("%s: %s.\n", host, result.Times)
		}
	}
	if options.asJSON && len(results) != 0 {
		err := json.NewEncoder(os.Stdout).Encode(results)
		if err != nil {
			return err
		}
	}
	return restartErr
}

// restartHost restarts one host and waits for it to come back.
func restartHost(dir string, app config.App, host string, options deployOptions) (restartResult, error) {
	result := restartResult{Host: host}
	client, err := newDeployClient(dir, app, host, app.Hosts[host].Address, options.verbose)
	if err != nil {
		return result, err
	}
	defer client.http.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(context.Background(), options.timeout)
	defer cancel()
	before, err := client.status(ctx)
	if err != nil {
		return result, err
	}
	err = servesApp(host, before.App, app.Name)
	if err != nil {
		return result, err
	}
	secrets, err := config.SecretsDir(dir, app)
	if err != nil {
		return result, exit.Failed(err)
	}
	key, err := loadDeployKey(secrets)
	if err != nil {
		return result, exit.Failed(err)
	}
	statement, err := intent.SignRestart(key, intent.Restart{Nonce: before.Nonce})
	if err != nil {
		return result, err
	}
	body, err := json.Marshal(statement)
	if err != nil {
		return result, err
	}
	if !options.asJSON {
		fmt.Printf("%s: restarting.\n", host)
	}
	err = client.request(ctx, http.MethodPost, "/v1/system/restart", "application/json", bytes.NewReader(body), nil)
	if err != nil {
		return result, err
	}
	agreed := time.Now()
	after, err := waitForRestart(ctx, client, agreed, restartPoll)
	if err != nil {
		return result, exit.Timeout(fmt.Errorf("the node agreed to restart, but did not come back within %s: %w", options.timeout, err))
	}
	result.Times = measureRestart(time.Since(agreed), after)
	if after.Current != before.Current {
		return result, fmt.Errorf("the node restarted, but runs release %s where it ran %s: %s",
			orNone(after.Current), orNone(before.Current), after.StartupError)
	}
	return result, nil
}

// waitForRestart asks the node for its status until it answers from a boot
// that started after since, and returns it.
func waitForRestart(ctx context.Context, client *deployClient, since time.Time, poll time.Duration) (deployStatus, error) {
	// The node is away while it restarts, so a failed request is no news.
	// A restart takes a few seconds, so the first question waits twice as
	// long as the rest.
	wait := time.NewTimer(2 * poll)
	defer wait.Stop()
	var last error
	for {
		select {
		case <-ctx.Done():
			if last == nil {
				last = errors.New("it has not restarted")
			}
			return deployStatus{}, last
		case <-wait.C:
		}
		wait.Reset(poll)
		// A connection from before the restart would only time out.
		client.http.CloseIdleConnections()
		// The node measures its uptime after the request is sent, so an uptime
		// shorter than the time from since to sending means it started after
		// since, however long the answer takes to arrive. It rounds its uptime
		// down to the millisecond, so the uptime is rounded up here.
		elapsed := time.Since(since)
		var after deployStatus
		after, last = client.status(ctx)
		if last != nil {
			continue
		}
		if time.Duration(after.UptimeMS+1)*time.Millisecond <= elapsed {
			return after, nil
		}
	}
}
