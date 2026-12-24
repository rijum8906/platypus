## What changed

<!-- One or two sentences on what this pull request does. -->

## Why

<!-- The problem it solves, or the issue it closes. Use "Closes #123" when it applies. -->

## Type of change

- [ ] Bug fix
- [ ] New feature
- [ ] Refactor
- [ ] Documentation
- [ ] Tests
- [ ] Infrastructure or tooling
- [ ] Breaking change (describe below)

## How I tested it

<!-- List the commands you ran, for example `just ci` or a specific test name. -->

## Checklist

- [ ] `just ci` passes (fmt-check, clippy, check, test-all)
- [ ] New behavior or bug fixes have a test
- [ ] Comments follow `docs/COMMENTING.md`, and `cargo doc --workspace --no-deps` has no warnings
- [ ] Migrations are reversible (both `.up.sql` and `.down.sql` updated) if the schema changed
- [ ] A decision record is added or updated in `docs/decisions/` for a design change
- [ ] No secrets, tokens, passwords, or filled `.env` files are included
- [ ] Documentation is updated if behavior or configuration changed

## Notes for reviewers

<!-- Anything that needs extra attention, open questions, or follow-up work. -->
