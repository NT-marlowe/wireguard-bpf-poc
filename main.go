package main

import (
	"fmt"
	"log"
	"os"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: crypto-tunnel <setup|run|teardown>")
		os.Exit(1)
	}

	switch os.Args[1] {
	case "setup":
		log.Println("netns/veth setup — run scripts/setup.sh setup")
	case "run":
		if err := run(); err != nil {
			log.Fatal(err)
		}
	case "teardown":
		log.Println("teardown — run scripts/setup.sh teardown")
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n", os.Args[1])
		os.Exit(1)
	}
}

func run() error {
	// TODO: load BPF objects, attach TC programs, run ping test
	log.Println("run: not yet implemented")
	return nil
}
