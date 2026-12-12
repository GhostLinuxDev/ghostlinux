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

// nodeFacts describes the node. The app's root has no /proc, so the kernel
// is asked through uname and sysinfo.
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

// appMemory is the memory the Go runtime holds from the kernel, less what it
// has handed back: close to the canary's resident size, which it cannot read
// without /proc.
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

// formatMemory describes the node's memory in megabytes, such as
// "512MB Total Kernel:138MB App:8MB Free:366MB". total is the memory
// the kernel manages, and the line gives the memory installed. Without /proc
// the canary cannot see the kernel's own use, so Kernel is what is neither
// free nor the app's: what boot reserved, the kernel, its file cache, GoHost
// and any other apps.
func formatMemory(total, free, app uint64) string {
	installed := installedMemory(total)
	kernel := uint64(0)
	if installed > free+app {
		kernel = installed - free - app
	}
	return fmt.Sprintf("%dMB Total Kernel:%dMB App:%dMB Free:%dMB",
		installed>>20, kernel>>20, app>>20, free>>20)
}

// installedMemory guesses the memory installed from the memory the kernel
// manages, which lacks what boot reserved: the kernel's image, its map of
// pages and the firmware's regions, a few percent. Machines have a power of
// two of memory or one and a half times one, such as 512MB, 768MB or 1GB,
// so the next such size up is the one installed.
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

// formatUptime gives a duration in days, hours and minutes, such as
// "3d 4h 12m".
func formatUptime(d time.Duration) string {
	minutes := int(d / time.Minute)
	days, minutes := minutes/(24*60), minutes%(24*60)
	hours, minutes := minutes/60, minutes%60
	if days > 0 {
		return fmt.Sprintf("%dd %dh %dm", days, hours, minutes)
	}
	return fmt.Sprintf("%dh %dm", hours, minutes)
}
