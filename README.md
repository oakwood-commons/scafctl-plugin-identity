# scafctl-plugin-identity

Retrieves authentication identity, claims, and group membership from
configured auth handlers without exposing tokens or secrets.

## Installation

~~~bash
# Install from the scafctl catalog
scafctl plugins install identity

# Or build and install locally from source
scafctl run action build
scafctl build plugin --force --name identity --kind provider --version 99.0.0 --platform "$(go env GOOS)/$(go env GOARCH)=dist/scafctl-plugin-identity$(go env GOEXE)"
~~~

## Usage

Declare the `identity` plugin in `bundle.plugins` and reference the
**identity** provider in your resolvers (see [examples/solution.yaml](examples/solution.yaml)
for a complete runnable example):

~~~yaml
bundle:
  plugins:
    - name: identity
      kind: provider
      version: ">=0.1.0"

spec:
  resolvers:
    # Check authentication status
    auth-status:
      resolve:
        with:
          - provider: identity
            inputs:
              operation: status

    # Get JWT claims for the current identity
    auth-claims:
      resolve:
        with:
          - provider: identity
            inputs:
              operation: claims

    # Get claims from a specific handler with a custom scope
    scoped-claims:
      resolve:
        with:
          - provider: identity
            inputs:
              operation: claims
              handler: entra
              scope: "api://my-app/.default"

    # List group memberships
    groups:
      resolve:
        with:
          - provider: identity
            inputs:
              operation: groups

    # List available auth handlers
    handlers:
      resolve:
        with:
          - provider: identity
            inputs:
              operation: list
~~~

### Operations

| Operation | Description |
|-----------|-------------|
| `status` | Returns authentication status, identity type, and token expiration metadata |
| `claims` | Returns parsed JWT claims (issuer, subject, email, etc.) |
| `groups` | Returns group memberships for the current identity |
| `list` | Lists available auth handlers and the default handler |

> **Device-code sessions require a `scope`.** When the host has no cached ID
> token (common with the Entra device-code flow), `claims` and `status` cannot
> derive an identity on their own and return the unauthenticated fallback with a
> warning. Supply a `scope` (e.g., `api://<app-id>/.default`) so the provider
> mints a scoped token and parses identity from it. Without a scope, downstream
> auth-gated resolvers are disabled.

### Inputs

| Input | Required | Description |
|-------|----------|-------------|
| `operation` | Yes | One of: `status`, `claims`, `groups`, `list` |
| `handler` | No | Auth handler name (uses default if omitted) |
| `scope` | No | OAuth scope for token requests (triggers scoped token flow). Required for device-code/token-only sessions where no ID token is cached; without it, `claims`/`status` return the unauthenticated fallback. |

## Development

Tasks are defined in [actions.yaml](actions.yaml) and executed with `scafctl`:

~~~bash
# Run unit tests with -race
scafctl run action test

# Run tests with atomic coverage
scafctl run action test-cover

# Check gofmt -s formatting
scafctl run action format-check

# Run linter
scafctl run action lint

# Run benchmarks
scafctl run action bench

# Build plugin binary
scafctl run action build

# Remove build and coverage artifacts
scafctl run action clean

# Full local CI pipeline (format-check, lint, test, build)
scafctl run action ci
~~~

## Local Testing

~~~bash
# Build and install as a local catalog artifact
scafctl run action build
scafctl build plugin --force --name identity --kind provider --version 99.0.0 --platform "$(go env GOOS)/$(go env GOARCH)=dist/scafctl-plugin-identity$(go env GOEXE)"

# Validate and dry-run the bundled example solution
scafctl validate -f examples/solution.yaml
scafctl run solution -f examples/solution.yaml --dry-run
~~~

## Release

Pushing a signed `vX.Y.Z` tag triggers [.github/workflows/release.yaml](.github/workflows/release.yaml), which invokes the shared `oakwood-commons/.github/.github/workflows/plugin-release.yml@v1` workflow using the built-in `GITHUB_TOKEN` (no static PAT required): it runs `-race` tests, builds multi-platform GoReleaser archives with keyless Cosign checksum signing, publishes and signs the OCI catalog artifact, and refreshes and verifies the catalog index.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

## License

Apache-2.0 -- see [LICENSE](LICENSE) for details.
