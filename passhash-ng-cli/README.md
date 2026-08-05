# passhash-ng (CLI)

Deterministic per-site password generator.

## Quick usage

Prompt for master key (no-echo):

* `./passhash-ng --site example.com --algo v2 --len 16`

Provide master key via stdin:

* `printf %s "$MASTER" | ./passhash-ng --site example.com --stdin --algo v2 --len 16`

Script-friendly (no trailing newline):

* `printf %s "$MASTER" | ./passhash-ng --site example.com --stdin --algo v2 --len 16 --no-newline`

Legacy compatibility:

* `printf %s "$MASTER" | ./passhash-ng --site example.com --stdin --algo v1 --len 16`

Hint (printed to stderr):

* `printf %s "$MASTER" | ./passhash-ng --site example.com --stdin --algo v2 --len 16 --hint`

## Build a static Linux binary (Docker)

This repo includes a Dockerfile that builds a static musl binary.

From repository root:

1. `cd passhash-ng-cli`
2. `docker build -t passhash-ng-build .`
3. Extract the binary:
   * `docker create --name passhash-ng-extract --entrypoint /passhash-ng passhash-ng-build:latest --help >/dev/null`
   * `docker cp passhash-ng-extract:/passhash-ng ./passhash-ng`
   * `docker rm passhash-ng-extract`

