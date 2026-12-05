// Package outbound limits the TCP ports an app or a background service may
// connect to. A deploy intent lists them, and GoHost applies the list with
// Landlock just before a release starts. Landlock checks the port only, not
// the address, and does not cover UDP, so DNS lookups over UDP still work.
package outbound

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// MaxPorts is the most ports one release may be given.
const MaxPorts = 32

// none is how Format writes an empty list.
const none = "none"

// Check reports whether ports is a list a deploy intent may carry: at most
// MaxPorts ports, each from 1 to 65535, in rising order with none repeated.
// One order means two equal lists are the same bytes.
func Check(ports []int) error {
	if len(ports) > MaxPorts {
		return fmt.Errorf("more than %d outbound ports", MaxPorts)
	}
	last := 0
	for _, port := range ports {
		if port < 1 || port > 65535 {
			return fmt.Errorf("outbound port %d is not from 1 to 65535", port)
		}
		if port <= last {
			return errors.New("outbound ports must be in rising order, with none repeated")
		}
		last = port
	}
	return nil
}

// Format writes ports as one command line argument.
func Format(ports []int) string {
	if len(ports) == 0 {
		return none
	}
	fields := make([]string, len(ports))
	for i, port := range ports {
		fields[i] = strconv.Itoa(port)
	}
	return strings.Join(fields, ",")
}

// Parse reads what Format wrote.
func Parse(text string) ([]int, error) {
	if text == none {
		return nil, nil
	}
	var ports []int
	for _, field := range strings.Split(text, ",") {
		port, err := strconv.Atoi(field)
		if err != nil {
			return nil, fmt.Errorf("invalid outbound port %q", field)
		}
		ports = append(ports, port)
	}
	err := Check(ports)
	if err != nil {
		return nil, err
	}
	return ports, nil
}
