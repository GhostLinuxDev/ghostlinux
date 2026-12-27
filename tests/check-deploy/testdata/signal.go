// Added only to the disposable canary built for crash tests.
package main

import (
	"log"
	"net/http"
	"os"
)

var signal string

func init() {
	switch signal {
	case "reject":
		// Start responding before the canary hashes its binary under emulation.
		log.Fatal(http.ListenAndServe("127.0.0.1:"+os.Getenv("PORT"), http.NotFoundHandler()))
	case "crash":
		go func() {
			waitForSignal()
			log.Fatal("test crash on request")
		}()
	case "start":
		waitForSignal()
	}
}

// QEMU forwards this request to the test runner.
func waitForSignal() {
	res, err := http.Get("http://10.0.2.101/" + signal)
	if err != nil {
		log.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		log.Fatal(res.Status)
	}
}
