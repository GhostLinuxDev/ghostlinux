package server

import (
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"runtime"
	"time"
)

const gopher = `
                       .--------------.
                       |  GhostLinux  |
                       '------..------'
     .-.   ______   .-.       ||
    ( (_.-'      '-._) )      ||
     '-/  .--.  .--. \-'      ||
      |  ( o  )( o  ) |       ||
      |   '--'  '--'  |       ||
      |      (__)     |       ||
      |      _||_     |  ,---(||)
      |     '-..-'    |-'     ||
      |               |       ||
       \             /        ||
        '-._______.-'
         _/       \_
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
		facts = append(facts, fact{"Memory", fmt.Sprintf("%d MiB free of %d MiB", node.freeMemory>>20, node.totalMemory>>20)})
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
