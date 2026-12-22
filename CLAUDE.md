# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this gem is

Radioactive is a hardened HTTP fetcher for URLs supplied by untrusted users — a near drop-in alternative to `URI.open` for link previews, image proxying, webhook delivery, and metadata extraction. It defends against the SSRF and DoS classes that `URI.open` leaves open (cloud-metadata exfiltration, RFC1918 access, DNS rebinding, slowloris, response/decompression bombs, redirect chains into private addresses, disallowed schemes).

**The spec is `docs/REQUIREMENTS.md` and it is authoritative.** Read it before designing or changing behavior; threat model, public API, defaults, error hierarchy, and explicit non-goals all live there. This file only summarizes things that constrain *how* you write code.

## Status

The v1 API is implemented and released: `Radioactive.fetch` and `Radioactive.open` in `lib/radioactive.rb` delegate to `Radioactive::Fetcher` (`lib/radioactive/fetcher.rb`), with address validation in `address_check.rb`, the error hierarchy in `errors.rb`, and `Result` in `result.rb`. Extend the existing code, and keep it matching the API surface in `docs/REQUIREMENTS.md`.

## Architectural constraints (from the spec)

These are non-negotiable design choices in `docs/REQUIREMENTS.md`. Don't propose changes that violate them without flagging the spec change first:

- **No global state, no `Radioactive.configure`.** Configuration is per-call or per-`Fetcher` instance. This is explicit in the spec to keep tests sane and avoid cross-tenant leaks.
- **`Net::HTTP` only.** No Faraday, HTTParty, `http.rb`, HTTP/2, HTTP/3, or gRPC. Use `Net::HTTP.start` directly — not `URI.open` — so timeouts and chunked reads are first-class.
- **GET only in v1.** No POST/PUT/DELETE. No WebSocket/SSE.
- **No outbound proxy support in v1**, no connection pooling, no HTTP caching, no retries, no circuit breakers, no MIME sniffing.
- **TLS:** system trust store is authoritative. `verify_mode = VERIFY_PEER` and there is no option to disable it. No TLS pinning, CT, or mTLS.
- **DNS pinning preserves SNI.** Resolve once via the injected `resolver`, validate every resolved address against `private_ranges`, then connect via `http.ipaddr = ip` while leaving `http.address` as the hostname so SNI and cert verification still work. Re-resolve and re-validate on every redirect (defeats DNS rebinding TOCTOU).
- **Strict address check:** if *any* resolved address is in a forbidden range, reject — defeats dual-A-record SSRF.
- **Size enforcement is on the raw socket reader**, not after decompression. Default `Accept-Encoding: identity`; compression is opt-in. Per-chunk size check (16 KB chunks); also reject when `Content-Length` exceeds `max_size` *before* reading the body.
- **All failures raise distinct subclasses of `Radioactive::Error`** so callers can rescue the base class and degrade gracefully. The hierarchy (`SchemeError`, `AddressError`, `TimeoutError`, `SizeError`, `RedirectError`, `EncodingError`, `ResponseError`) is fixed by the spec — don't invent new top-level error classes.
- **`Result` is a frozen `Data.define(:url, :final_url, :status, :headers, :body, :hops)`.** Don't change the shape; downstream code pattern-matches on it.
- **Inject `resolver` and `clock`** rather than calling `Resolv` / `Process.clock_gettime` directly inside fetch logic — the spec calls these out as test seams.
- **Sockets close on every exit path**, success or raise. No leaking connections.

## Commands

- `bin/setup` — install dependencies (wraps `bundle install`).
- `bin/console` — IRB session with the gem preloaded.
- `bundle exec rake` — default task: runs `test`, `lint`, then `types`. All must pass.
- `bundle exec rake test` — Minitest suite (driven by `Minitest::TestTask`, picks up `test/**/test_*.rb`).
- `bundle exec rake test TESTOPTS="--name=/pattern/"` — run a single test or matching subset.
- `ruby -Ilib -Itest test/test_radioactive.rb` — run one test file directly without rake.
- `bundle exec rake lint` / `bundle exec rake lint:all:autocorrect` — run all linters / autofix.
- `bundle exec rake lint:rubyfmt` / `lint:rubyfmt:autocorrect` — `rubyfmt` (Homebrew binary, not a gem) check / reformat; skips paths in `.rubyfmtignore`.
- `bundle exec rake security` — bundler-audit + gitleaks; also runs as a pre-push hook (`prek install --hook-type pre-push`).
- `bundle exec rake security:audit` — `bundler-audit` update + scan; also runs as a pre-commit hook on every commit.
- `bundle exec rake security:gitleaks` — secret scan of the working tree (respects `.gitignore`). gitleaks also runs on staged changes (pre-commit) and on PR commits (CI `secrets` job); config and allowlists in `.gitleaks.toml`.
- Pre-commit hooks (`.pre-commit-config.yaml`, run by `prek`) cover gitleaks, security audit, and rubyfmt. Install with `prek install`.
- `bundle exec rake gem:build` / `gem:install` / `gem:release` — gem packaging tasks (release is maintainer-only; it runs the default checks, then tags `vX.Y.Z`, pushes, and publishes to rubygems.org).

## Layout and conventions

- Code lives under `lib/radioactive/`; the entry point `lib/radioactive.rb` sets up Zeitwerk and defines the `Radioactive` module. New files are autoloaded, so name them after the constant they define; `errors.rb` defines several constants, so it is ignored by the loader and required explicitly.
- Long-form design docs live in `docs/`. `docs/REQUIREMENTS.md` is the spec; treat it as a contract and update it deliberately (in the same commit as behavior changes) rather than letting code and spec drift.
- RBS signatures live in `sig/radioactive.rbs` — keep them in sync when adding public API.
- Versioning: bump `Radioactive::VERSION` in `lib/radioactive/version.rb` for releases.
- Ruby version: gemspec requires `>= 3.3.0`. Match that when writing code (no 3.4-only syntax unless you also bump it).
- CI (`.github/workflows/main.yml`) runs on pushes to `main` and on pull requests. Jobs: `test` (matrix over Ruby 3.3–4.0, installed without the `development`/`tools` groups because some of those gems need Ruby >= 4.0, so tests are loaded directly rather than via rake), `lint` (current rubyfmt from Homebrew, unpinned), `types` (`rake types`), `scan_ruby` (bundler-audit), and `secrets` (gitleaks over the pushed/PR commits). When you add a Ruby version to the gemspec range, update the workflow to match. Keep local rubyfmt current (`brew upgrade rubyfmt`) so it agrees with CI.
