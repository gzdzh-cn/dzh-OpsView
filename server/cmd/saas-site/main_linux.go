//go:build linux

package main

import (
	"log"
	"os"

	"opsview/siteservice"
)

func main() {
	if err := siteservice.Run(os.Args[1:]); err != nil {
		log.Fatal(err)
	}
}
