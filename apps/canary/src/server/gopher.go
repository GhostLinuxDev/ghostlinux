package server

import (
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"runtime"
	"runtime/metrics"
	"time"
)

const gopher = `
                .--------------.
                |  GhostLinux  |
                '------..------'
       _.------._       ||
   _ .'          '. _   ||
  ( /   .-.  .-.   \ )  ||
   /   ( o )( o )   \   ||
  |     '-'  '-'     |  ||
  |        ()        |  ||
  |     '-.__.-'     |  ||
  |        ||        |=(||)
   \                /   ||
    '.            .'    ||
      '-.______.-'      ||
       (_)    (_)
`

var homePage = template.Must(template.New("home").Parse(`<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>GhostLinux</title></head>
<body><pre>{{.Gopher}}
{{range .Facts}}{{printf "%-9s" .Name}} {{.Value}}
{{end}}</pre></body></html>
`))

type fact struct {
	Name, Value string
}

// homeHandler draws a gopher, and below it what the app knows of its node.
func homeHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	data := struct {
		Gopher string
		Facts  []fact
	}{gopher, nodeFacts()}
	err := homePage.Execute(w, data)
	if err != nil {
		slog.Error("write the home page", "error", err)
	}
}

// Use uname and sysinfo because the app has no /proc.
func nodeFacts() []fact {
	node := readNode()
	facts := []fact{
		{"Host", homeInfo.Hostname},
		{"Address", homeInfo.IP},
	}
	// GoHost names its release only from release 2026.12.7.
	if homeInfo.GohostRelease != "" {
		facts = append(facts, fact{"Release", "Ghost Linux " + homeInfo.GohostRelease})
	}
	facts = append(facts, fact{"Kernel", node.kernel})
	if node.uptime > 0 {
		facts = append(facts, fact{"Uptime", formatUptime(node.uptime)})
	}
	if node.totalMemory > 0 {
		facts = append(facts, fact{"Memory", formatMemory(node.totalMemory, node.freeMemory, appMemory())})
	}
	facts = append(facts,
		fact{"CPUs", fmt.Sprint(runtime.NumCPU())},
		fact{"Go", runtime.Version()},
	)
	return facts
}

// nodeInfo is what the kernel says of the node.
type nodeInfo struct {
	kernel      string
	uptime      time.Duration
	totalMemory uint64
	freeMemory  uint64
}

// appMemory approximates resident memory from Go runtime stats without /proc.
func appMemory() uint64 {
	samples := []metrics.Sample{
		{Name: "/memory/classes/total:bytes"},
		{Name: "/memory/classes/heap/released:bytes"},
	}
	metrics.Read(samples)
	for _, sample := range samples {
		if sample.Value.Kind() != metrics.KindUint64 {
			return 0
		}
	}
	total, released := samples[0].Value.Uint64(), samples[1].Value.Uint64()
	if released > total {
		return 0
	}
	return total - released
}

// formatMemory reports estimated installed memory. Without /proc, Kernel includes
// everything outside free and app memory, including boot reservations, file cache,
// GoHost and other apps.
func formatMemory(total, free, app uint64) string {
	installed := installedMemory(total)
	kernel := uint64(0)
	if installed > free+app {
		kernel = installed - free - app
	}
	return fmt.Sprintf("%dMB Total Kernel:%dMB App:%dMB Free:%dMB",
		installed>>20, kernel>>20, app>>20, free>>20)
}

// installedMemory rounds usable memory up to allow for boot reservations. It
// assumes RAM sizes are powers of two or 1.5 times a power of two.
func installedMemory(total uint64) uint64 {
	for size := uint64(64 << 20); size != 0; size <<= 1 {
		if total <= size {
			return size
		}
		if total <= size+size/2 {
			return size + size/2
		}
	}
	return total
}

func formatUptime(d time.Duration) string {
	minutes := int(d / time.Minute)
	days, minutes := minutes/(24*60), minutes%(24*60)
	hours, minutes := minutes/60, minutes%60
	if days > 0 {
		return fmt.Sprintf("%dd %dh %dm", days, hours, minutes)
	}
	return fmt.Sprintf("%dh %dm", hours, minutes)
}
