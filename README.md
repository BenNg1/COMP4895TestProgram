# BIG Black-Box Protocol Tester

A Python integration tester for BIG clients, servers, and managers.

This project is easiest to use if you think about it in two simple paths:

- if you are testing a client, run a fake peer against the client
- if you are testing a server, run both the manager-side tests and the client/chat-side tests

The tester supports:

- BIG `0.2` (`0x02`) manager/server behavior
- RFC BIG `0.3` (`0x03`) chat/client behavior
- Markdown, JSON, or text reports
- Windows launching Linux binaries through `wsl.exe`

## First Time Setup

- Use Python 3.10 or newer.
- Run commands from the project parent directory, for example `d:\Code\BCIT\Comp4985`.
- If your binary is a Linux ELF on Windows, launch it with `wsl.exe -- ...`.
- Use `--report something.md` so each run leaves behind a readable report.

## If You Are Testing A Client

There are two common client types:

- clients that connect to a chat server directly: use `fake-server`
- clients that connect to a server manager first: use `fake-manager`

### Client To Fake Server

Use this when the client ultimately talks to a chat server, or does an activated-server lookup and then reconnects to a server.

Generic CLI:

```bash
python -m COMP4895TestProgram --mode fake-server --target client --host 0.0.0.0 --port 9100 --suite all --timeout 30 --report client-report.md --launch "<client launch command w/ path>"
```

Manual run:

```bash
python -m COMP4895TestProgram --mode fake-server --target client --host 0.0.0.0 --port 9100 --suite all --timeout 30 --report client-report.md
```

What this runs:

- `client-chat-edge-session`
- `client-bad-version-response` if `--launch` is used
- `client-oversized-response` if `--launch` is used
- `client-truncated-response` if `--launch` is used

What `client-chat-edge-session` checks:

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

Important notes:

- To exercise message-send checks manually, keep the client open and send at least one normal message and one `10000`-character message.
- If you use `--input-script`, the tester can replay stdin input in the background for line-oriented clients.
- If a destructive abuse case cannot be run because the client was not freshly launched, it is reported as `SKIP`.
- If a case simply times out, it is reported as `SKIP`, not `FAIL`.

Example client commands:

Mark & Kiana:

```bash
python -m COMP4895TestProgram --mode fake-server --target client --host 0.0.0.0 --port 9100 --suite all --timeout 30 --report client-mark-report.md --launch "/d/Code/BCIT/Comp4985/markppleasegod -m 192.168.1.149 -p 9100"
```

Jago:

```bash
python -m COMP4895TestProgram --mode fake-server --target client --host 0.0.0.0 --port 9100 --suite all --timeout 30 --report jago-report.md --launch "d/Code/BCIT/Comp4985/client-jago 192.168.1.149 9100"
```

### Client To Fake Manager

Use this when the client speaks to a manager first and expects discovery, account, login, and channel-management flows on that manager-facing connection.

Generic CLI:

```bash
python -m COMP4895TestProgram --mode fake-manager --target client --host 0.0.0.0 --port 42069 --suite all --timeout 60 --report client-report.md --launch "<client launch command w/ path>"
```

Manual run:

```bash
python -m COMP4895TestProgram --mode fake-manager --target client --host 0.0.0.0 --port 42069 --suite all --timeout 60 --report client-report.md
```

What this runs:

- `client-chat-session`
- `client-bad-version-response` if `--launch` is used
- `client-oversized-response` if `--launch` is used
- `client-truncated-response` if `--launch` is used

What `client-chat-session` checks:

- `client-connect`
- `client-active-server-read-request`
- `client-header-padding-zero`
- `client-auth-consistent`
- `client-user-create`
- `client-user-read`
- `client-login`
- `client-channel-list`
- `client-channel-read`
- `client-message-send`
- `client-message-edit`
- `client-message-delete`
- `client-messages-read`
- `client-users-read`
- `client-process-health`

Important notes:

- This path is meant for manager-speaking clients such as Ryan/Dilin style clients.
- The fake manager accepts both legacy `0x02` and RFC `0x03` style manager-side behavior where applicable.
- If a launched client exits during the session, the report includes `client-process-health` with the likely reason and whether the exit looked handled cleanly.
- If a case times out waiting for the client, it is reported as `SKIP`.

Example client command:

Ryan and Dilin:

```bash
python -m COMP4895TestProgram --mode fake-manager --target client --host 0.0.0.0 --port 42069 --suite all --timeout 60 --report ryan-report.md --launch "d/Code/BCIT/Comp4985/client-ryan-dillin-milestone3-final 192.168.1.149"
```

## If You Are Testing A Server

For a server, you usually want both of these:

1. manager-side tests with `fake-manager`
2. client/chat-side tests with `fake-client`

### Server To Fake Manager

Use this to test whether the server registers correctly with the manager and handles manager-side edge cases.

Generic CLI:

```bash
python -m COMP4895TestProgram --mode fake-manager --target server --host 0.0.0.0 --port 42069 --suite all --report server-manager-report.md --launch "<server launch command>"
```

What this runs:

- `server-register`
- `server-activation-ack`
- `server-bad-version-response`
- `server-oversized-response`
- `server-truncated-response`

What these cover:

- registration with the manager
- activation / keep-alive behavior
- bad-version manager response handling
- oversized response handling
- truncated response handling

Important notes:

- This path now accepts both legacy `0x02` registration/activation behavior and RFC `0x03` registration plus server-initiated activation / keep-alive behavior.
- If a case times out waiting for the server to connect or continue, it is reported as `SKIP`.
- Some server logs like `Error reading from server manager ...` can be expected during destructive cases because the tester intentionally closes or corrupts the manager socket.

### Server To Fake Clients

Use this to test the real chat behavior of the server from the client side.

Generic CLI:

```bash
python -m COMP4895TestProgram --mode fake-client --target server --host 127.0.0.1 --port 9100 --suite all --report server-client-report.md --launch "<server launch command w/path>"
```

What this runs:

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

What `server-chat-session` checks:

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

What the additional fake-client cases check:

- duplicate username rejection with `AlreadyExists`
- missing message read rejection with `NotFound`
- users-read returning both logged-in chat participants
- edited message bodies persisting through a follow-up `Message/Read`
- editing a missing message with `NotFound`
- deleting a missing message with `NotFound`
- bad-version request handling
- invalid-size request handling
- truncated request handling

Important notes:

- `fake-client --target server` sends RFC chat requests with BIG version `0x03` by default.
- If a server requires a manager before it starts listening, make sure its manager dependency is satisfied before expecting `fake-client` coverage to work.
- If a case times out waiting for the server to connect or respond, it is reported as `SKIP`.

Example server commands:

Tommy:

```bash
python -m COMP4895TestProgram --mode fake-manager --target server --host 0.0.0.0 --port 42069 --suite all --report tommy-manager-report.md --launch "d/Code/BCIT/Comp4985/server-TommyV3 9100 192.168.1.149 42069"
```

```bash
python -m COMP4895TestProgram --mode fake-client --target server --host 127.0.0.1 --port 9100 --suite all --report tommy-client-report.md --launch "d/Code/BCIT/Comp4985/server-TommyV3 9100 192.168.1.149 42069"
```

## Reports

Use `--report` to write a report as:

- `.md` or `.markdown`
- `.json`
- `.txt`

How to read the results:

- `PASS`: the test ran and the behavior matched what the tester expected
- `FAIL`: the test ran and the behavior was wrong or unsafe
- `SKIP`: the test was not exercised, could not be run safely, or timed out before there was enough evidence to grade it

## Useful Flags

- `--launch CMD`
  Launch the target automatically.
- `--report FILE`
  Write a Markdown, JSON, or text report.
- `--timeout SECONDS`
  Increase this for slower clients or servers.
- `--strict rfc`
  Enforce RFC `0x03` behavior more strictly where supported.
- `--input-script FILE`
  Replay scripted stdin to a launched client.
- `--fail-fast`
  Stop on the first hard failure.

## Notes

- On Windows, `--launch` can start Windows executables directly. For Linux binaries, use `wsl.exe -- ...client launch command w/ path`.
- The tester now continues through the full suite by default and produces the final report at the end.
- For launched abuse tests, either “stayed running” or “exited cleanly” is treated as a pass. The tester only fails those cases when the exit looks abnormal.
