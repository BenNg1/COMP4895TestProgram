# Test Report

## Summary

| Status | Count |
| --- | ---: |
| PASS | 7 |
| FAIL | 0 |
| SKIP | 11 |

## Results

| Test | Status |
| --- | --- |
| client-bad-version-response | SKIP |
| client-oversized-response | SKIP |
| client-truncated-response | SKIP |
| client-connect | PASS |
| client-protocol-version | PASS |
| client-active-server-read-request | PASS |
| client-user-create | PASS |
| client-login | PASS |
| client-channel-list | PASS |
| client-channel-read | SKIP |
| client-message-send | SKIP |
| client-message-send-10000 | SKIP |
| client-message-receive | SKIP |
| client-message-receive-10000 | SKIP |
| client-messages-read | SKIP |
| client-users-read | SKIP |
| client-logout | SKIP |
| client-chat-edge-session | PASS |

### client-bad-version-response

- Status: `SKIP`
- Details:

```text
not run without --launch because this destructive case needs a fresh client reconnect
```

### client-oversized-response

- Status: `SKIP`
- Details:

```text
not run without --launch because this destructive case needs a fresh client reconnect
```

### client-truncated-response

- Status: `SKIP`
- Details:

```text
not run without --launch because this destructive case needs a fresh client reconnect
```

### client-connect

- Status: `PASS`
- Details:

```text
client connected from 127.0.0.1:56029
```

### client-protocol-version

- Status: `PASS`
- Details:

```text
client used implementation BIG version 0.2 (0x02)
```

### client-active-server-read-request

- Status: `PASS`
- Details:

```text
legacy active-server lookup from 127.0.0.1:56029 -> 127.0.0.1 id=1
```

### client-user-create

- Status: `PASS`
- Details:

```text
user-create username='alice'
```

### client-login

- Status: `PASS`
- Details:

```text
login from 127.0.0.1:56030
```

### client-channel-list

- Status: `PASS`
- Details:

```text
channel-list requested
```

### client-channel-read

- Status: `SKIP`
- Details:

```text
stage was not reached during the session
```

### client-message-send

- Status: `SKIP`
- Details:

```text
stage was not reached during the session; use the client to send a normal message and a 10000-character message while the tester is running
```

### client-message-send-10000

- Status: `SKIP`
- Details:

```text
stage was not reached during the session; use the client to send a normal message and a 10000-character message while the tester is running
```

### client-message-receive

- Status: `SKIP`
- Details:

```text
stage was not reached during the session
```

### client-message-receive-10000

- Status: `SKIP`
- Details:

```text
stage was not reached during the session
```

### client-messages-read

- Status: `SKIP`
- Details:

```text
stage was not reached during the session
```

### client-users-read

- Status: `SKIP`
- Details:

```text
stage was not reached during the session
```

### client-logout

- Status: `SKIP`
- Details:

```text
stage was not reached during the session
```

### client-chat-edge-session

- Status: `PASS`
- Details:

```text
Observed stages:
- legacy ActivatedServer/Read request -> 127.0.0.1 id=1
- client closed the connection
- client reconnected from 127.0.0.1:56030
- user-create username='alice'
- login request
- channel-list -> [1]
- client closed the connection
```
