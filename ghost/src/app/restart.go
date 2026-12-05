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
func measureRestart(elapsed time.Duration, after deployStatus) (restartTimes, bool) {
	if after.Boot == nil || after.UptimeMS == nil {
		return restartTimes{}, false
	}
	boot, uptime := *after.Boot, *after.UptimeMS
	// The node answered some time after its deploy API was ready.
	total := elapsed.Milliseconds() - (uptime - boot.ready())
	before := total - nodeRestartDelay.Milliseconds() - boot.Stopping - boot.ready()
	return restartTimes{Total: total, BeforeKernel: max(before, 0), bootTimes: boot}, true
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

// restartPoll is how often ghost asks a restarting node for its status. It
// is short, as the node's own clock times everything but the wait.
var restartPoll = 200 * time.Millisecond

// errNoRestart is returned for a host whose GoHost came before ghost restart.
var errNoRestart = errors.New("this node's GoHost cannot restart on request; run ghost upgrade gohost first")

// restart restarts each host in turn, waits for it to come back running the
// release it ran, and says how long it took. It stops at the first host
// that fails.
func restart(dir string, config appConfig, options deployOptions) error {
	if config.Kind == kindService {
		return commandError{2, fmt.Errorf("run ghost restart from the folder of the node's app, not of a background service")}
	}
	names := deployTargetNames(config, options.host)
	if len(names) == 0 {
		return commandError{2, fmt.Errorf("no deployment targets in %s; configure a host or use --host", configName)}
	}
	for _, name := range names {
		_, _, err := resolveDeployHost(config, name)
		if err != nil {
			return err
		}
	}
	if options.timeout <= 0 {
		return commandError{2, fmt.Errorf("--timeout must be positive")}
	}
	var results []restartResult
	var restartErr error
	for _, host := range names {
		result, err := restartHost(dir, config, host, options)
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
func restartHost(dir string, config appConfig, host string, options deployOptions) (restartResult, error) {
	result := restartResult{Host: host}
	client, err := newDeployClient(dir, config, host, config.Hosts[host].Address, options.verbose)
	if err != nil {
		return result, err
	}
	defer client.http.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(context.Background(), options.timeout)
	defer cancel()
	var before deployStatus
	err = client.request(ctx, http.MethodGet, "/v1/status", "", nil, &before)
	if err != nil {
		return result, err
	}
	err = servesApp(host, before.App, config.Name)
	if err != nil {
		return result, err
	}
	if before.UptimeMS == nil {
		return result, errNoRestart
	}
	if before.Nonce == "" {
		return result, errOldImage
	}
	secrets, err := secretsDir(dir, config)
	if err != nil {
		return result, commandError{3, err}
	}
	key, err := loadDeployKey(secrets)
	if err != nil {
		return result, commandError{3, err}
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
	after, err := waitForRestart(ctx, client, agreed, restartPoll, func(deployStatus) bool { return true })
	if err != nil {
		return result, commandError{5, fmt.Errorf("the node agreed to restart, but did not come back within %s: %w", options.timeout, err)}
	}
	result.Times, _ = measureRestart(time.Since(agreed), after)
	if after.Current != before.Current {
		return result, fmt.Errorf("the node restarted, but runs release %s where it ran %s: %s",
			orNone(after.Current), orNone(before.Current), after.StartupError)
	}
	return result, nil
}

// waitForRestart asks the node for its status until it answers from a boot
// that started after since and done accepts the status, and returns it. A
// node from before ghost restart gives no uptime, and is taken to have
// restarted when done accepts it.
func waitForRestart(ctx context.Context, client *deployClient, since time.Time, poll time.Duration, done func(deployStatus) bool) (deployStatus, error) {
	// The node is away while it restarts, so a failed request is no news.
	ticker := time.NewTicker(poll)
	defer ticker.Stop()
	var last error
	for {
		select {
		case <-ctx.Done():
			if last == nil {
				last = errors.New("it has not restarted")
			}
			return deployStatus{}, last
		case <-ticker.C:
		}
		// A connection from before the restart would only time out.
		client.http.CloseIdleConnections()
		// The node measures its uptime after the request is sent, so an uptime
		// shorter than the time from since to sending means it started after
		// since, however long the answer takes to arrive. It rounds its uptime
		// down to the millisecond, so the uptime is rounded up here.
		elapsed := time.Since(since)
		var after deployStatus
		last = client.request(ctx, http.MethodGet, "/v1/status", "", nil, &after)
		if last != nil {
			continue
		}
		restarted := after.UptimeMS == nil || time.Duration(*after.UptimeMS+1)*time.Millisecond <= elapsed
		if restarted && done(after) {
			return after, nil
		}
	}
}
