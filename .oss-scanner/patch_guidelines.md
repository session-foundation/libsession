# How we would like libsession patches made

## Size and scope of a fix

- Fix the root cause and keep the change narrow. No refactoring, renaming or reformatting of code the
  fix does not need.
- If the same mistake occurs at sibling call sites, fix those too, in a shared helper where one fits.
- Keep public headers in `include/session/` source-compatible where possible, and say so when a fix cannot.
- Change the wire format, the config format or the database schema only when nothing else fixes the
  problem.

## Code style

- Match the file being changed.
- Format with `./utils/format.sh`, which runs clang-format 19 over the tree. It is installed in the
  image.
- C++20. Use the helpers that are already in the tree before adding one.
- Write a comment only for what the code cannot show: why this approach is needed, or an ordering or
  lifetime that a later change could break. Do not restate the code or describe the change.
- Write comments in complete sentences that make sense on their own.
- Do not name people in comments, tests or commit messages.

## Tests

- Add a Catch2 `TEST_CASE` to the matching `tests/test_*.cpp`. It should fail without the fix.
- Run `testAll` in both `/src/build` and `/src/build-asan`.

## Branch and commit message

- Against `dev`.
- A plain imperative subject without a trailing period, at most 72 characters.
- One logical change per commit. Say in a short paragraph what was wrong and what the user-visible effect
  was.
- No attribution trailers.
