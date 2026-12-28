# Contributing to Athar

Most contributions are rules. This page says what a rule pull request needs, what reviewers look for, and how to propose changes to the CLI or the format. The rule format is defined in [spec/athar-spec.md](spec/athar-spec.md); naming, the checklist and a template are in [rules/README.md](rules/README.md).

## Contributing a rule

1. Write the rule from a real response. A captured `GET /` goes under `raw` in a test, as received. If you only have an engine's stored record or a write-up, say so in a comment in the test.
2. Run what CI runs:

   ```bash
   go run ./cli/cmd/athar verify -strict rules
   ```

3. Convert it for the engines you use and read the fidelity notes:

   ```bash
   go run ./cli/cmd/athar convert rules/<category>/<file>.yml
   ```

4. Regenerate the layout list in [rules/README.md](rules/README.md) and open the pull request. The list is written from the rule files; don't edit it by hand, CI fails when it is out of date:

   ```bash
   go run ./scripts/rules-layout
   ```

One product per pull request is easiest to review. Several rules for one product (title, favicon, certificate) belong together.

### What reviewers look for

These points come up in most reviews.

- **Description.** It starts with "Detects" and says what the rule matches and where the signal comes from: the file and, where it helps, the function. Then it says what does not match.
- **Title.** `<Category> - <Product> <Signal>`, for example `Remote Access - ttyd Web Terminal Server Header`.
- **References.** Link the file the signal comes from, pinned to a commit and line, not only the repository's front page.
- **Other versions and modes.** Check what older releases and other configurations answer, not only the build you captured: a tool that added a login, a dashboard that is off in production, a page that is translated. A second answer becomes a second rule, linked with `related` type `similar`, because an `or` across fields can't be converted for every engine.
- **Near misses.** A `no_match` test is a response the rule could plausibly be fooled by: another product with a similar title, a generic page with the same word, the hash of another real icon. The same title with "Documentation" added, or the rule's hash with one character changed, only proves that matching is exact.
- **Confidence.** `medium` when the rule rests on words or defaults other software can share, such as a one-word title.
- **False positives.** Name what is not the product but would match. For banner and header rules that includes honeypots, which copy them.
- **Wildcards.** In a value, `?` and `*` are Sigma's wildcards. Write `\?` and `\*` for the characters themselves, as in `'/login\?next=%2F'`.
- **Engine results.** If you ran the converted query on an engine, put the engine, the date and the hit count in the pull request description, not in the rule.

### Capturing a response safely

Run the software yourself, bound to `127.0.0.1`, and capture its answer there. Only fetch a host on the internet if you are allowed to test it, and then only with a plain `GET /`. Replace host names, user names and local paths in a captured response and say in the test comment what you replaced.

## Contributing code

The CLI is in `cli/`, with the Go module at the repository root. Before you open a pull request, run:

```bash
gofmt -l . && go vet ./... && go test ./... && go run ./cli/cmd/athar verify -strict rules
```

When `nmap` and `nuclei` are installed, `go test` also runs the generated Nmap script and Nuclei templates against each rule's tests; CI always does.

A change in behaviour goes into the documentation in the same pull request: [README.md](README.md), [cli/README.md](cli/README.md), and the spec if the rule format changes.

## Proposing a change to the format

Open an issue first. The rule format changes only with the maintainers' agreement, and a feature goes into it only when real rules need it. [docs/decisions.md](docs/decisions.md) lists what is decided, what is open and what is deferred, with the reason for each.

## Licence

Rules are licensed under the [Detection Rule License 1.1](LICENSE.Detection.Rules.md). By contributing a rule you license it under those terms. Fill `author` the way you want to be credited; when you adapt someone else's rule, keep their `author` and add yours.

## AI agents

[AGENTS.md](AGENTS.md) tells coding agents how to turn a search-engine query or a response into a rule. A rule written with an agent is reviewed like any other.
