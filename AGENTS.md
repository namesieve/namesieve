# Repo rules for namesieve

These rules apply to each person and each AI agent that changes this repo.

## Work tracking

- Plan and track work in [GitHub issues](https://github.com/namesieve/namesieve/issues).
- Do not add plan or ledger files to the repo.
- Each pull request names its issue, if there is one.
- Record a decision that differs from the issue or the design in the pull request.

## Design

- [docs/design.md](docs/design.md) is the authority. Change it in the same pull request as the behavior.
- Pi-hole FTL v6.9.1 is the reference for behavior. Do not copy its code (it has a different license).

## Git

- Work on a branch and open a pull request. `main` is protected.
- Use merge commits. Sign each commit.
- Add no AI attribution to commits or pull requests.

## Build and CI

- The tools run in containers. Use `make` (see [README.md](README.md)).
- Run `make ci` before each commit.
- `make ci` is the check that a change must pass.
- CI skips the build stages for a change with documents only. Such a change gets no release.

## Dependencies

- Pin each dependency by hash (see "Dependencies" in the design).
- Change `Cargo.lock` with `make lock`, or with a pull request of Dependabot. No known CVEs.

## Code

- No `unsafe` code.
- Keep comments short. Use Simplified Technical English where it stays clear.
- A comment gives the reason, not the steps. Name the RFC section if a rule comes from an RFC.
- Change only what the issue needs. Use the functions that exist before you add one.

Rust:

- `make fmt` formats the code. `make lint` must give no warnings. Do not use `#[allow]` without a reason.
- Data from the network, a file or the kernel must not cause a panic. Return an error.
- Give each queue, cache and wait that a client or a server can cause a limit.
- Do not block in `async` code, and do not hold a `std` lock across an `.await`.
- Log a repeated failure one time, or use `log::repeated`.

Python:

- Python is for tests only. Use `uv` environments. Follow PEP 8 and PEP 257.
- `ruff` checks the format and the docstrings. `make e2e` runs it.

## Tests

- Write a failing test before the code. Test real behavior only.
- Each bug fix must have a regression guard: a test that fails without the fix and passes with it. This is also true for a fix after a review.
- Run the guard on the code without the fix, and see it fail for the correct reason. A guard that you did not see fail proves nothing.
- Name the guard in the pull request, and say that it failed without the fix. If a guard is not possible, give the reason there.
- Do not remove or weaken a guard to make a change pass.
- Put Rust unit tests in the module that they test.
- End-to-end tests are in `e2e/`, with `pytest` and not `unittest`.
- `e2e/base_test_case.py` has `BaseTestCase`, with the steps that more than one focus area uses.
- Each focus area is a folder with its own base class, for example `CliBaseTestCase` in `e2e/cli/cli_base_test_case.py`.
- Leaf classes extend the base class of their area. They contain only their data, their setup (`config`, `serve`, fixtures) and scenarios.
- Never import from another `test_*.py` file. Move the shared step to a base class.
- Each class name in `e2e/` is unique.
- Each scenario docstring has a summary line and Given, When and Then lines.
- Run `make e2e-docs` after a scenario change.
- Copy a table of the module (`dict(RECORDS)`) before a scenario changes it. A change stays for the next scenarios.

## Privacy

- Put no real personal or household names, MAC addresses, config or query logs in this repo.
- Use `example` domains, `192.0.2.0/24` and MAC addresses that start with `02:`.
