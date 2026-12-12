package app

import "os"

// appVariables are the variables of GoHost's own environment that an app is
// given: the node's public IPv4 address, whether to log more, and the
// release of Ghost Linux the node booted, as update.BootedRelease names it.
var appVariables = []string{"GOHOST_APP_IPV4", "GOHOST_APP_DEBUG", "GOHOST_RELEASE"}

// appEnvironment is the whole environment an app starts with: the port it
// listens on, when port is not empty, and the appVariables that are set.
// Nothing else of GoHost's environment goes, such as what the kernel passed
// it from its command line. The result is never nil, which would give the
// app all of GoHost's environment.
func appEnvironment(port string) []string {
	env := []string{}
	if port != "" {
		env = append(env, "PORT="+port)
	}
	for _, name := range appVariables {
		value := os.Getenv(name)
		if value != "" {
			env = append(env, name+"="+value)
		}
	}
	return env
}
