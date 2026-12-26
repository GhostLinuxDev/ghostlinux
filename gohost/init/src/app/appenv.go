package app

import "os"

// Only these GoHost variables may reach an app.
var appVariables = []string{"GOHOST_APP_IPV4", "GOHOST_APP_DEBUG", "GOHOST_RELEASE"}

// Environment includes optional PORT and allowed variables. Never return nil
// because that would inherit all of GoHost's environment.
func Environment(port string) []string {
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
