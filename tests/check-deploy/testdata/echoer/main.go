package main

import (
	"fmt"
	"os"
)

var build string

func main() {
	fmt.Printf("echoer %s uid=%d env=%d\n", build, os.Getuid(), len(os.Environ()))
}
