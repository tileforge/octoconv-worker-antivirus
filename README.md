# OctoConv Antivirus Worker

Check uploads with a local ClamAV daemon before OctoConv dispatches conversions,
previews or archive work. Core controls the policy for each client.

## Deployment

Use the `antivirus` profile of OctoConv Standalone. It runs three processes from
the same image. FreshClam updates signatures, clamd reads them without network
access, and `antivirus-worker` connects to Core using mutual TLS and Worker
Protocol v2. Only the worker can read its identity. Only FreshClam has a writable
signature volume. No ClamAV TCP port is published.

Wait for the first signature update before enabling a policy. Budget up to 4 GiB
for clamd, including signature reloads. The [manifest](schema/manifest-antivirus.json)
is for the private `octoconv.scan.antivirus` capability. One assignment carries
one signed input URL and one signed JSON output URL. The worker verifies the
source digest and streams content to `/scan/clamd.sock`. Use an absolute
`ANTIVIRUS_CLAMD_SOCKET` for a different local socket. Configure that daemon to run in UTC because
its VERSION reply has no timezone field.

## Results

| Verdict | Meaning |
|---|---|
| `no_detection` | ClamAV returned OK with a current signature database |
| `detected` | The scanner reported a signature |
| `incomplete` | An encrypted container, size limit, depth limit or database condition prevented a complete result |
| `error` | The scanner or file transfer failed |

Only `no_detection` can pass a required check. A negative detection has limits.
Keep format checks, sandboxing and decompression limits enabled. Coverage depends
on the file types and limits supported by ClamAV. The supplied configuration
enables alerts for encryption and exceeded scan limits. Do not substitute a
daemon with silent limit handling.

The worker accepts up to 100 MiB. The database must be at most 72 hours old.
The memory cache holds at most 512 negative detections for five minutes. Each
lookup checks the live database, the authenticated client scope, policy and
digest. Failed and incomplete checks are never cached.

## Development

Run `mise run test` and `mise run lint`. To exercise a disposable daemon with the
provided configuration, set `TEST_CLAMD_SOCKET` and run
`go test -count=1 -tags integration ./internal/antivirus -run TestClamdLive`. The integration
test includes the harmless EICAR marker, a nested archive and plain text.
