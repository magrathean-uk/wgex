# WGEX public source

Start with `CONTRIBUTING.md` and `docs/README.md`. Base a contribution on the current public branch. Submit a focused diff that another contributor can build and verify from a public checkout.

For a package change, use the package's tests through the relevant `justfile` recipe. The core check is `just test WGEXCore`. For public documentation use `just docs-check` and inspect links from the published reader's perspective. Keep examples synthetic and preserve attribution, licences and third-party notices.

Review the actual public diff for accidental local paths, reports and personal configuration. Keep active network settings and installed services untouched during local checks. Publishing source, distribution binaries and platform builds require separate release evidence.
