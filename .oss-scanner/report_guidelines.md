# How we would like libsession reports written

## Layout and length

- One root cause per report. Aim for a page, plus the reproducer.
- Use these sections in this order: Summary, Attacker and impact, Root cause, Reproduction, Suggested
  fix.
- Open the Summary with one sentence that says who can do what to whom.

## What every report should state

- The commit that was scanned.
- Which adversary from the threat model is needed, and what they must already have: a Session ID,
  membership of a group, control of a service node, and so on.
- The path from the untrusted input to the faulty code, as file and function names.
- The severity, with the line of the threat model's scale that it rests on.
- A reproducer, preferably a Catch2 `TEST_CASE` that fails before the fix, with the command that runs it
  and its output. Include the sanitizer report for a memory error.
- Whether the public API reaches the faulty code with the arguments a real client passes.
- What was run and what was only read. If the full path was not exercised, name the step that was
  assumed.

## Style

- Start the title with the component: `config: ...`, `onionreq: ...`, `core: ...`.
- Plain Markdown with short paragraphs. Put code, commands and output in fenced blocks.
- State facts plainly. Say so where something is uncertain.
