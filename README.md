# BIG Black-Box Protocol Tester

A Python harness for black-box testing binaries in your BIG project.

It supports three roles:

- `fake-manager`: pretend to be the server manager and test a **server** binary
- `fake-server`: pretend to be a server and test a **client** binary
- `real-manager`: talk to the **real server manager** with fake peers and verify manager behavior

This package is built against the server-manager wire format in your uploaded project:

- BIG version `0.2` (`0x02`)
- 8-byte header
- big-endian body length
- server registration / activation / active-server lookup / log forwarding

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

### `fake-server`

Built-in cases:

- `client-active-server-read-request`
- `client-connect-observe`
- `client-bad-version-response`
- `client-oversized-response`
- `client-truncated-response`

Because the uploaded files define the **manager/server** side more clearly than the **client/server** message set, `fake-server` also supports scenario JSON files for custom client-facing protocol flows.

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

### Test `client-mark` against a fake manager

Manual launch:

```bash
python -m COMP4895TestProgram --mode fake-manager --target client --host 0.0.0.0 --port 9100 --suite basic --report client-mark-report.md
./client-mark -m 192.168.1.149 -p 9100
```

The built-in `client-chat-session` case accepts the manager discovery request, then handles the follow-up account creation, login, and empty channel-list flow on the same port so `client-mark` can stay connected long enough for integration testing.

### Test a client binary against a fake server

Manual launch:

```bash
python -m COMP4895TestProgram --mode fake-server --target client --port 9100 --suite basic
./client 127.0.0.1 9100
```

`basic` is the normal one-shot client test: it expects an `ActivatedServer/Read/Request` and replies with `0.0.0.0` / id `0`.
Use `--case client-connect-observe` when you only want to inspect the first client message without grading the normal request/response flow.

Auto-launch:

```bash
python -m COMP4895TestProgram --mode fake-server --target client --port 9100 --suite abuse --launch "./client 127.0.0.1 9100"
```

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

- `--mode {fake-manager,fake-server,real-manager}`
- `--target {client,server,manager}`
- `--host HOST` default `127.0.0.1`
- `--port PORT`
- `--suite {basic,abuse,all}`
- `--case CASE`
- `--timeout SECONDS` default `3.0`
- `--launch CMD`
- `--manager-cmd CMD`
- `--cwd PATH`
- `--strict {impl,rfc}`
- `--verbose`
- `--report FILE`
  Supports `.txt`, `.json`, `.md`, and `.markdown`
- `--keep-going`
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

## Notes

- This harness is strongest on the server-manager contract because that part is clearly defined in the uploaded project files.
- `fake-server` is intentionally more configurable because the exact client/server message set is not fully fixed by the files you uploaded here.
- Fake-peer modes open the listening socket before the target is launched, and they relaunch the target for each case so multi-case suites produce cleaner results.
- Some abuse tests can only truly grade peer robustness when `--launch` is used, because then the tester can see whether the launched process stayed alive.
- On Windows, `--launch` can start normal Windows executables directly. If the target is a Linux ELF binary, launch it from WSL or pass an explicit `wsl.exe ...` command.
- `client-mark` speaks to the manager using the same 8-byte BIG header format, but it expects discovery, account-create, login/logout, and channel-list request/response types rather than the simpler server-registration flow.
