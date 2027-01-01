package main

import (
	"os"
	"zteplus-plugin-box/applet"
)

func main() {
	os.Exit(applet.RunCLI(os.Args))
}
