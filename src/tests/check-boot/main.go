package main

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"time"
)

const (
	bootMessage = "GoHost booted (PID 1)"
	appMessage  = "GoHost app listening on port 8080 (UID 65534, GID 65534)"
	dhcpAnswer  = "IP-Config: Got DHCP answer"
	bootTimeout = 30 * time.Second
	uptime      = 5 * time.Second
)

func main() {
	requireDHCP := flag.Bool("require-dhcp", false, "require a DHCP lease in the QEMU boot log")
	flag.Parse()
	args := flag.Args()
	if len(args) < 2 {
		fmt.Fprintln(os.Stderr, "Usage: check-boot [-require-dhcp] PORT QEMU [ARG ...]")
		os.Exit(1)
	}
	port, err := strconv.Atoi(args[0])
	if err != nil || port < 1 || port > 65535 {
		fmt.Fprintln(os.Stderr, "Invalid HTTP check port.")
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := check(ctx, args[0], args[1:], *requireDHCP); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println(bootMessage)
	fmt.Println(appMessage)
	fmt.Printf("QEMU stayed up for %s.\n", uptime)
	fmt.Println("GET / returned HTTP 200 with the app's hostname, IPv4 address, and version.")
}

func check(parent context.Context, port string, args []string, requireDHCP bool) (err error) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	vm := exec.CommandContext(ctx, args[0], args[1:]...)
	output, err := vm.StdoutPipe()
	if err != nil {
		return err
	}
	vm.Stderr = vm.Stdout
	if err := vm.Start(); err != nil {
		return fmt.Errorf("start QEMU: %w", err)
	}
	defer func() {
		cancel()
		_ = vm.Wait()
	}()

	scanner := bufio.NewScanner(output)
	scanner.Buffer(make([]byte, 4096), 1024*1024)
	lines := make(chan string)
	go func() {
		defer close(lines)
		for scanner.Scan() {
			select {
			case lines <- scanner.Text():
			case <-ctx.Done():
				return
			}
		}
	}()

	var log strings.Builder
	defer func() {
		if err != nil {
			fmt.Fprint(os.Stderr, log.String())
		}
	}()
	timer := time.NewTimer(bootTimeout)
	defer timer.Stop()
	var bootSeen, appSeen, ready bool
	var lease, network string
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case line, ok := <-lines:
			if !ok {
				if err := scanner.Err(); err != nil {
					return fmt.Errorf("read QEMU output: %w", err)
				}
				return errors.New("QEMU stopped before the boot check passed")
			}
			fmt.Fprintln(&log, line)
			switch {
			case strings.Contains(line, "Kernel panic"):
				return errors.New("the kernel panicked")
			case strings.Contains(line, "GoHost app failed:") || strings.Contains(line, "GoHost app exited"):
				return errors.New("the GoHost app exited during the boot check")
			}
			bootSeen = bootSeen || strings.Contains(line, bootMessage)
			appSeen = appSeen || strings.Contains(line, appMessage)
			if requireDHCP && strings.Contains(line, dhcpAnswer) {
				lease = strings.TrimSpace(line)
			}
			if requireDHCP && strings.Contains(line, "ipaddr=10.0.2.15,") && strings.Contains(line, "mask=255.255.255.0,") {
				network = strings.TrimSpace(line)
			}
			if !ready && bootSeen && appSeen {
				ready = true
				timer.Reset(uptime)
			}
		case <-timer.C:
			if ready {
				if requireDHCP && (lease == "" || network == "") {
					return errors.New("QEMU boot log did not show the expected DHCP lease and netmask")
				}
				if err := checkHTTP(ctx, port); err != nil {
					return err
				}
				if requireDHCP {
					fmt.Println("DHCP gave the node 10.0.2.15 with netmask 255.255.255.0.")
				}
				return nil
			}
			return fmt.Errorf("GoHost init and the unprivileged app were not ready within %s", bootTimeout)
		}
	}
}

func checkHTTP(ctx context.Context, port string) error {
	client := &http.Client{
		Timeout:       3 * time.Second,
		Transport:     &http.Transport{},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	defer client.CloseIdleConnections()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+net.JoinHostPort("127.0.0.1", port)+"/info", nil)
	if err != nil {
		return err
	}
	response, err := client.Do(request)
	if err != nil {
		return fmt.Errorf("GET / failed: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("GET / returned HTTP %d, expected 200", response.StatusCode)
	}
	var info struct {
		Hostname   string `json:"hostname"`
		IP         string `json:"ip"`
		AppVersion string `json:"app_version"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 4096)).Decode(&info); err != nil {
		return fmt.Errorf("decode GET / response: %w", err)
	}
	digest, err := hex.DecodeString(info.AppVersion)
	if info.Hostname == "" || info.IP != "10.0.2.15" || err != nil || len(digest) != 32 {
		return fmt.Errorf("GET / returned unexpected app info: %+v", info)
	}
	return nil
}
