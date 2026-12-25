# Working on Flasgo

Rules for AI agents and people who change this repository. Flasgo is an async-first Python 3.14+ web framework with its own ASGI
core. Applications rely on it for their security, so a small mistake here becomes a hole in every one of them.

`.junie/guidelines.md` holds the same baseline for JetBrains Junie. If you change a rule here, check whether it needs changing
there too.

## Every fix and feature needs a security check

A change is not finished until you have tried to break it. Fixes need this as much as features do: several fixes in this project
closed one hole and opened another.

Before you call a change done:

1. **Name what an attacker controls.** Usually that is the URL, headers, cookies, body, WebSocket messages, timing, disconnects,
   and the DNS of any host they supply. Another website in a visitor's browser is an attacker too.
2. **Follow those values through the new code** and ask the questions below.
3. **Write the attack as a test,** next to a test for the legitimate use. Both must exist, and the attack test must fail without
   your change. Undo the change once to see it fail.
4. **Look for the same mistake elsewhere:** HTTP and WebSocket, sync and async, app and blueprint, memory and Redis, routes and
   `/docs` or `/metrics`.
5. **Say what you did not check.** Do not claim more in the README or changelog than the tests show.

Questions to ask:

- **Can a permission check be skipped without an error?** If the framework cannot tell whether a declared `Depends()` or
  `authorize()` will run, it must raise at registration, never continue. Think of wrappers, bound methods, class methods,
  `functools.partial`, callable objects, and class decorators such as `@dataclass(slots=True)`.
- **Can a client set a value that the developer fixed?** Check defaults, bound arguments, and names shared with path parameters.
- **Does the cost grow faster than the input?** Avoid nested loops, `x in some_list`, repeated slicing, and slow codecs (`idna`)
  on client data. Check the length first. Measure with n, 2n, and 4n. Remember that one slow call on the event loop stops every
  client.
- **Can one client affect others?** Think of shared objects, module-level state, reused threads, full tables, shared limits, and
  values that request parsing accepts but a response or stream then refuses.
- **Does it fail closed?** An exception, timeout, or outage must not grant access. A client can cause timeouts on purpose, for
  example by never sending its body.
- **What reaches logs, errors, and headers?** No credentials in logs, no internals in responses, no unvalidated text in headers.

Do not weaken these defaults without the maintainer's explicit approval: host allowlist, CSRF token and origin checks, signed
session cookies, no-store cache headers, request size and time limits, failure throttling and security logging, SSRF helpers, and
docs and metrics being off by default.

Report vulnerabilities as `SECURITY.md` describes. Never put an unreleased one in a public issue, pull request, or commit message.

## Do not break applications

- Public behaviour stays compatible: everything exported from `flasgo`, settings, defaults, and status codes. If a break is
  unavoidable, ask first and list it in `CHANGELOG.md`.
- Compare old and new behaviour when you rewrite something. Running both on random input finds more than reading does.
- Fix the cause. If a second special case is needed in the same place, the design is wrong.

## Developer experience

- A mistake in application code should fail at startup with a message that names the function or parameter and says what to do.
- Prefer one obvious way that works in every decorator order over a rule in the docs.
- Every README example must run as shown.

## Performance

- Code that runs for every request must stay cheap. Move work to registration time, use one compiled pattern instead of a loop over
  characters, and do not repeat work that an earlier step did.
- Measure before and after with the same script, and report both numbers. Never trade a security check for speed.
- Plain `def` application code runs in worker threads and `async def` code on the event loop. Framework code must not block the loop.

## Code

- Python 3.14: no `from __future__ import annotations`, `type` aliases, `X | Y`, precise types on public functions, and
  `@typing.override` on overrides. Prefer `dataclass(slots=True)` for small containers.
- Match the surrounding code, and keep changes small. Comments explain why, not what.
- No new runtime dependency when the standard library or existing code can do the job.
- `tests/` holds deterministic tests that use the in-repo test client. Use a real server only when the client cannot show the
  behaviour.
- Update `README.md` for anything users notice and `CHANGELOG.md` under `[Unreleased]`.

## Before you finish

All of these must pass. CI runs them too.

```bash
uv run ruff check .
uv run ruff format --check .
uv run ty check
uv run pytest
```

The Redis tests start their own local server and are skipped if neither `redis-server` nor `valkey-server` is installed, so install
one before you change anything that uses Redis. Commit and push only when asked to.
