# ZatchBuster Project Rules

## PRD Validation
- After implementing a feature or phase, always validate against the PRD/roadmap before opening the PR. Trace every checkbox, CLI flag, and feature claim to actual code. Fix all gaps before the PR goes up - never leave dead flags, unchecked items, or unimplemented roadmap promises.
- Before tagging a release: validate every PRD/roadmap checkbox by tracing from CLI flag -> config struct -> main.zig -> worker execution. README claims (pool sizes, output formats, feature lists) must match actual code constants.

## Zig
- Always run `zig fmt src/` before committing.
- Always run `zig build test` before committing to verify no regressions.
- Thread config flags (insecure, use_tls, proxy, auto_tune, auto_bail) from CLI config through PoolConfig to actual use in workers - never hardcode behavior.
- A module that compiles and has passing unit tests can still be completely disconnected from the main program. Always verify the import chain from main.zig to the module.
- Never delegate fuzz mode to dir mode with path manipulation. If the template engine handles FUZZ in any position (URL, headers, body), pass the path as-is.

## Git
- Never commit directly to main. Always use feature branches.
- Run `zig fmt src/` before every commit.
- Never commit, tag, push, or merge without the user explicitly asking for each step. After implementing, stop and let the user test. Treat commit, push, PR creation, merge, and tag as separate actions each needing explicit go-ahead.
- Never include real IPs, hostnames, or internal service names in public PR descriptions or commit messages. Use sanitized examples (example.com, 10.0.0.1) or describe results generically.
- After merging a version bump to main, always create a git tag and GitHub release with release notes.
- Use patch version bumps (x.y.Z) for features/optimizations, not minor bumps (x.Y.0), unless the user says otherwise.
