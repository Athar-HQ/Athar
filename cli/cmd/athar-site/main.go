// Command athar-site writes the static web page that shows every rule's
// queries and templates, so that people can use them without the athar
// command-line tool. .github/workflows/pages.yml publishes it to GitHub
// Pages.
//
//	go run ./cli/cmd/athar-site -o _site
package main

import (
	"flag"
	"fmt"
	"os"
)

func main() {
	rules := flag.String("rules", "rules", "folder with the rules")
	out := flag.String("o", "_site", "folder to write the page to")
	commit := flag.String("commit", "", "commit the page is built from, shown in the footer")
	flag.Parse()
	if flag.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "athar-site: unexpected argument %q\n", flag.Arg(0))
		os.Exit(2)
	}
	s, err := load(*rules)
	if err == nil {
		s.Commit = *commit
		err = s.write(*out)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "athar-site: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("wrote %d rules for %d services to %s\n", s.Rules, len(s.Services), *out)
}
