# BIG Black-Box Protocol Tester

A Python harness for black-box testing binaries in your BIG project.

It supports four roles:

- `fake-manager`: pretend to be the server manager and test a **server** binary
- `fake-server`: pretend to be a server and test a **client** binary
- `fake-client`: pretend to be one or more clients and test a **server** binary
- `real-manager`: talk to the **real server manager** with fake peers and verify manager behavior

This package is built around the server-manager wire format in your uploaded project and the chat/client flows in your RFC:

- BIG version `0.2` (`0x02`)
- RFC BIG version `0.3` (`0x03`)
- 8-byte header
- big-endian body length
- server registration / activation / active-server lookup / log forwarding

For `fake-server`, the harness also supports RFC-style chat/client flows from your `0.3.rfc.txt`, including user, channel, message, history, and user-list message types.

## What this version can verify now

### `fake-manager`

Built-in cases:

- `server-register`
- `server-activation-ack`
- `server-bad-version-response`
- `server-oversized-response`
- `server-truncated-response`

When `--target client` is used, built-in cases:

- `client-chat-session`

When `--target server` is used, the fake manager now accepts both legacy `0x02` registration/activation behavior and RFC `0x03` registration plus server-initiated activation / keep-alive behavior.

### `fake-server`

Built-in cases:

- `client-chat-edge-session`
- `client-active-server-read-request`
- `client-connect-observe`
- `client-bad-version-response`
- `client-oversized-response`
- `client-truncated-response`

`client-chat-edge-session` is the default session-style client test. It supports the common client pattern where the binary first asks for an activated server, disconnects, and then reconnects to the returned fake server address on the same port. It records the stages it sees and checks message edge cases once the client starts chatting.

Because the uploaded files define the **manager/server** side more clearly than the **client/server** message set, `fake-server` still supports scenario JSON files for custom client-facing protocol flows.

### `fake-client`

Built-in cases:

- `server-chat-session`
- `server-user-create-duplicate-reject`
- `server-message-read-missing-reject`
- `server-users-read-includes-peer`
- `server-message-update-persists`
- `server-edit-missing-reject`
- `server-delete-missing-reject`
- `server-long-message-handling`
- `server-bad-version-request`
- `server-invalid-size-request`
- `server-truncated-request`

`fake-client --target server` sends RFC chat requests with BIG version `0x03` by default, because the user/channel/message flows are the RFC-side protocol.

### `real-manager`

Built-in cases:

- `manager-register-id0`
- `manager-register-duplicate-id`
- `manager-client-read-none`
- `manager-activation-ack-roundtrip`
- `manager-disconnect-cleanup`
- `manager-oversized-body`
- `manager-partial-header`
- `manager-log-write` if `--manager-log-file` is supplied

## Requirements

- Python 3.10+
- Standard library only

## Usage

### Test a server binary against a fake manager

Manual launch:

```bash
python -m COMP4895TestProgram --mode fake-manager --target server --port 9000 --suite basic
./server 127.0.0.1 9000
```

Auto-launch:

```bash
python -m COMP4895TestProgram --mode fake-manager --target server --port 9000 --suite all --launch "./server 127.0.0.1 9000"
```

The fake-manager suite is the manager-side integration layer. It verifies registration, activation acknowledgement, and manager-facing malformed-response robustness. Pair it with `fake-client --target server` when you also want automated chat/client-side verification of the same server.

### Test a server binary against fake clients

Auto-launch:

```bash
python -m COMP4895TestProgram --mode fake-client --target server --host 127.0.0.1 --port 9100 --suite all --launch "./server 127.0.0.1 9100" --report server-report.md
```

Manual launch:

```bash
python -m COMP4895TestProgram --mode fake-client --target server --host 127.0.0.1 --port 9100 --suite all --report server-report.md
./server 127.0.0.1 9100
```

The built-in `server-chat-session` case opens two fake clients and automatically checks:

- user creation and user lookup
- login and logout
- channel list and channel read
- message create
- self-echo and peer broadcast delivery
- single-message readback
- history retrieval
- users-read
- message edit
- message delete
- history after delete
- handling of a `10000`-byte message

Additional fake-client server cases automatically check:

- duplicate username rejection with `AlreadyExists`
- missing message read rejection with `NotFound`
- users-read returning both logged-in chat participants
- edited message bodies persisting through a follow-up `Message/Read`
- editing a missing message with `NotFound`
- deleting a missing message with `NotFound`
- bad-version request handling
- invalid-size request handling
- truncated request handling

The destructive malformed-request cases are safest with `--launch`, because the tester restarts the server for each case. Without `--launch`, those destructive cases are skipped.
When a case simply times out waiting for the target to connect or reply, the report now marks it as `SKIP` instead of `FAIL`.

### Test `client-mark` against a fake manager

Manual launch:

```bash
python -m COMP4895TestProgram --mode fake-manager --target client --host 0.0.0.0 --port 9100 --suite basic --report client-mark-report.md
./client-mark -m 192.168.1.149 -p 9100
```

The built-in `client-chat-session` case accepts the manager discovery request, then handles the follow-up account creation, user lookup, login, channel list, channel join, and message-oriented flows on the same port so manager-speaking clients can be exercised more deeply.
The report now breaks that session into stage-level results that closely mirror the `fake-server` client report, including `client-connect`, `client-active-server-read-request`, `client-header-padding-zero`, `client-auth-consistent`, `client-user-create`, `client-user-read`, `client-login`, `client-channel-list`, `client-channel-read`, `client-message-send`, `client-message-edit`, `client-message-delete`, `client-messages-read`, and `client-users-read`.
If you use `--suite all --launch ...`, the fake manager also runs the same malformed-response client robustness checks: `client-bad-version-response`, `client-oversized-response`, and `client-truncated-response`.
When a launched client exits during a session, the report now includes `client-process-health` with the likely exit reason and whether the tester considers that exit handled cleanly.
For manager-speaking clients that reconnect several times before reaching chat, the tester now refreshes its idle window after each reconnect so normal login/channel setup does not end the session before message-send testing begins. It also uses a shorter per-connection timeout during setup, then switches back to the full session timeout once the client joins a channel so interactive chat sessions do not get dropped right after join. The fake-manager runner can now keep handling helper lookups on fresh connections while an existing chat socket remains open, which matters for clients that resolve usernames or history immediately after receiving a message echo.

### Test a client binary against a fake server

Manual launch:

```bash
python -m COMP4895TestProgram --mode fake-server --target client --host 0.0.0.0 --port 9100 --suite all --timeout 30 --report client-report.md
./client 127.0.0.1 9100
```

The default `fake-server` path now runs `client-chat-edge-session`, which keeps the suite together across the client's initial activated-server lookup and its follow-up reconnect to the fake chat server.
During that session the tester can score:

- connection and protocol version
- legacy `ActivatedServer/Read` clients
- reconnect-after-discovery behavior
- zeroed header padding / reserved byte usage
- auth consistency across requests
- RFC user create / login / logout
- user-read lookups
- user-create `UserId=0` behavior
- login/logout status-byte correctness
- channel list and channel read
- channel-list and channel-read request structure
- client `Message/Create`, `Message/Update`, and `Message/Delete` traffic
- client `Messages/Read` history requests
- history-request structure checks
- users-read request structure checks
- channel consistency across message-related requests
- monotonic message-create timestamps
- whether a `10000`-byte client message was observed
- whether the client stayed connected after the fake server echoed a normal message and a `10000`-byte message back
- optional `Users/Read` requests

If you want the report to enforce RFC version `0.3` exactly, add `--strict rfc`.
If you want to exercise the send-side checks, keep the client open after it logs in and send at least one normal message plus one `10000`-character message while the tester is running. The receive-side echo checks are triggered from those sends, so the tester will not immediately inject a long message the moment the client connects.
Use `--case client-connect-observe` when you only want to inspect the first client message without grading the full session flow.

Auto-launch:

```bash
python -m COMP4895TestProgram --mode fake-server --target client --port 9100 --suite all --launch "./client 127.0.0.1 9100"
```

Auto-launch with backend input automation:

```bash
python -m COMP4895TestProgram --mode fake-server --target client --port 9100 --suite all --timeout 30 --launch "./client 127.0.0.1 9100" --input-script examples/chat_client_input_script.json --report client-report.md
```

Destructive response-abuse cases such as bad-version, oversized, and truncated responses still require a fresh client launch between cases, so they are only auto-run when `--launch` is provided. Without `--launch`, those cases are reported as skipped instead of timing out waiting for a reconnect.
When `--input-script` is provided, the tester replays scripted stdin input to each launched client process in the background. This turns line-oriented chat actions such as sending a normal message, sending a `10000`-character message, requesting history, editing or deleting messages, requesting lists, and logging out into fully automated steps.

### Test the real server manager

If the manager is already running on `127.0.0.1:9000`:

```bash
python -m COMP4895TestProgram --mode real-manager --port 9000 --suite basic
```

If you want the harness to launch it:

```bash
python -m COMP4895TestProgram --mode real-manager --port 9000 --suite all --manager-cmd "./server-manager 9000"
```

If you want to verify log writing too:

```bash
python -m COMP4895TestProgram --mode real-manager --port 9000 --suite all --manager-cmd "./server-manager 9000" --manager-log-file ./servermanager.log
```

## CLI arguments

- `--mode {fake-manager,fake-server,fake-client,real-manager}`
- `--target {client,server,manager}`
- `--host HOST` default `127.0.0.1`
- `--port PORT`
- `--suite {basic,abuse,all}`
- `--case CASE`
- `--timeout SECONDS` default `3.0`
- `--launch CMD`
- `--input-script FILE`
- `--manager-cmd CMD`
- `--cwd PATH`
- `--strict {impl,rfc}`
- `--verbose`
- `--report FILE`
  Supports `.txt`, `.json`, `.md`, and `.markdown`
- `--keep-going` continue running all tests after failures
- `--fail-fast` stop at the first failure
- `--max-body N` default `1048576`
- `--oversize-len N` default `1000000`
- `--slow-send-delay SEC`
- `--fuzz-count N`
- `--manager-log-file PATH`
- `--scenario FILE`

## Scenario JSON

Use `--scenario` when you want custom scripted client/server flows.

Example fake server:

```bash
python -m COMP4895TestProgram --mode fake-server --target client --port 9100 --scenario examples/fake_server_scenario.json
```

Example fake manager:

```bash
python -m COMP4895TestProgram --mode fake-manager --target server --port 9000 --scenario examples/fake_manager_scenario.json
```

Supported scenario steps:

- `expect_message`
- `send_message`
- `send_raw_hex`
- `sleep`
- `close`

`expect_message` can also verify `body_hex` and `body_utf8` for more specific client/server checks.

### Example step format

```json
{
  "action": "expect_message",
  "version": 2,
  "resource": 0,
  "action_code": 0,
  "direction": 0,
  "body_len": 5
}
```

## Input Script Format

Use `--input-script` with `--launch` when you want the tester to drive a launched client in the background.

Supported formats:

- Plain text: each line is sent to the client stdin as-is
- JSON: either a top-level array of steps or an object with `"steps": [...]`

Supported JSON step shapes:

- `"hello"` sends `hello\n`
- `{ "sleep": 1.5 }` waits before the next action
- `{ "text": "hello" }` sends `hello\n`
- `{ "text": "x", "repeat": 10000 }` sends a `10000`-character line
- `{ "text": "/logout", "delay_before": 0.5 }` waits and then sends a line
- `{ "hex": "1b5b41" }` sends raw bytes

Example:

```json
{
  "steps": [
    { "sleep": 2.0 },
    { "text": "hello from automated tester" },
    { "sleep": 0.5 },
    { "text": "x", "repeat": 10000 },
    { "sleep": 0.5 },
    { "text": "/logout" }
  ]
}
```

The included starter script is [examples/chat_client_input_script.json](/d:/Code/BCIT/Comp4985/COMP4895TestProgram/examples/chat_client_input_script.json). Adjust the commands and delays to match your client's actual UI flow.
If your client supports message history, edit, or delete through slash commands or menu actions, add those client-specific steps to your input script so the new `client-messages-read`, `client-message-edit`, and `client-message-delete` stages are exercised automatically.

## Notes

- This harness is strongest on the server-manager contract because that part is clearly defined in the uploaded project files.
- `fake-server` is intentionally more configurable because the exact client/server message set is not fully fixed by the files you uploaded here.
- Fake-peer modes open the listening socket before the target is launched, and they relaunch the target for each case so multi-case suites produce cleaner results.
- For `fake-server --target client`, the default chat suite now keeps one connection open and records multiple stage results from that session, which avoids the old reconnect timeout problem during manual client testing.
- The tester now continues through the full suite by default and produces the final report at the end. Use `--fail-fast` if you want the older stop-on-first-failure behavior.
- Some abuse tests can only truly grade peer robustness when `--launch` is used, because then the tester can see whether the launched process stayed alive.
- For launched abuse tests, the tester now treats either "stayed running" or "exited cleanly" as a pass. It only fails the case when the process exit looks abnormal, such as a likely crash or signal-style termination.
- `--input-script` is designed for launched, line-oriented clients. On Windows, when it launches a Linux ELF client through `wsl.exe`, the tester now tries to allocate a pseudo-terminal via `script` inside WSL so stdin-driven TUIs have a better chance of working.
- On Windows, `--launch` can start normal Windows executables directly. If the target is a Linux ELF binary, launch it from WSL or pass an explicit `wsl.exe ...` command.
- `client-mark` speaks to the manager using the same 8-byte BIG header format, but it expects discovery, account-create, login/logout, and channel-list request/response types rather than the simpler server-registration flow.
