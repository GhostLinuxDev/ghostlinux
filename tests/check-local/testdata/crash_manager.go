// Compiled into PID 1 only in the disposable check-manager image.
package app

import (
	"log"
	"os"
	"time"
)

func init() {
	if os.Getpid() == 1 {
		go crashManager()
	}
}

// The first repeat of an app release is the first crash restart.
func crashManager() {
	seen := map[string]int{}
	for {
		time.Sleep(100 * time.Millisecond)
		direct.Lock()
		var manager *os.Process
		repeated := false
		for pid, cmd := range direct.children {
			if len(cmd.Args) < 2 {
				continue
			}
			switch cmd.Args[1] {
			case "--manager":
				manager = cmd.Process
			case "--release-app":
				release := cmd.Args[2]
				if first := seen[release]; first != 0 && first != pid {
					repeated = true
				}
				seen[release] = pid
			}
		}
		direct.Unlock()
		if repeated && manager != nil {
			// Allow init to receive the activate request for the new process.
			time.Sleep(500 * time.Millisecond)
			if err := manager.Kill(); err != nil {
				log.Printf("check-manager: %v", err)
			} else {
				log.Print("check-manager: killed manager after first app crash")
			}
			return
		}
	}
}
