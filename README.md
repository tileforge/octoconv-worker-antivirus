# 🐙 OctoConv Antivirus Worker

<a name="octoconv-antivirus-worker"></a>Check uploads with a local ClamAV daemon before OctoConv dispatches
conversions, previews or archive work. Core controls scanning for each client.

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/readme/hero-mobile.svg">
    <img src="assets/readme/hero.svg" width="100%"
         alt="ClamAV reports no detection for a text note, allowing Core to continue file validation.">
  </picture>
</p>

[Quick start](#quick-start) · [Results](#results) · [Deployment](#deployment) · [Manifest](schema/manifest-antivirus.json)

## Quick start

**Run the worker** on a Linux host or VM.
From the root of a fresh [OctoConv Standalone](https://github.com/tileforge/octoconv/blob/main/deploy/standalone/README.md) checkout, run

```sh
./octoconv install --profiles antivirus
```

**Existing installation.** Changing profiles can restart Core. During a
maintenance window, stop new submissions, [pause active roles](https://github.com/tileforge/octoconv/blob/main/deploy/standalone/README.md#pause-for-maintenance)
and wait for running jobs to finish. Add `antivirus` to `COMPOSE_PROFILES`
in `deploy/standalone/.env`, keeping the profiles already enabled.
From `deploy/standalone`, run `(unset COMPOSE_PROFILES && docker compose up -d --build)`
so the shell does not override the saved list. Check worker sessions
and resume only the roles you paused.

**Configure the client.** Wait for the [first signature update](#deployment).
An operator must enable the [client policy](https://github.com/tileforge/octoconv/blob/main/docs/API.md#antivirus).
Start with `optional` and verify a report before switching to `required`.
The default `disabled` policy rejects explicit scan requests with HTTP 422.

**Scan a text file.** Use Bash, curl 7.76+ and a [client key](https://github.com/tileforge/octoconv/blob/main/deploy/standalone/README.md#client-access)
in an empty directory. The first request returns your policy. The second
submits one file to Core and returns the report directly.

```bash
printf 'Order ready for review\n' > note.txt
# Use a trusted host. Before entering a key, check that Core owns the
# loopback port with docker compose ps core in deploy/standalone.
# Set API_PORT to the published port if it differs from 8090.
API="http://127.0.0.1:${API_PORT:-8090}"
read -rs -p 'OctoConv API key ' OCTOCONV_API_KEY
printf 'Authorization: ApiKey %s\n' "$OCTOCONV_API_KEY" |
  curl -q --noproxy 127.0.0.1 -sS --fail-with-body "$API/v1/scan" -H @-
printf 'Authorization: ApiKey %s\n' "$OCTOCONV_API_KEY" |
  curl -q --noproxy 127.0.0.1 -sS --fail-with-body "$API/v1/scan" -H @- -F file=@note.txt
```

**Expected result** — With current signatures, look for these fields in the
report. Check `verdict` even on HTTP 200. A completed scan can report a threat.

```json
{"engine":"clamav","verdict":"no_detection"}
```

Use the report's `id` with `GET /v1/scan/{id}` to read it again for seven
days with the same client. No job polling is needed.

## Results

To scan an ordinary job in `optional` mode, add `-F scan=true` to the
submission. In `required` mode, Core checks every input automatically.
If the worker goes offline, required uploads stop until service returns
or an operator changes the policy.

| Verdict | Meaning | Effect on a checked job |
|---|---|---|
| `no_detection` | ClamAV returned OK with a current database | Continue normal validation |
| `detected` | The scanner reported a signature | HTTP 422 `threat_detected` |
| `incomplete` | Encryption, size, depth or database conditions blocked a complete check | HTTP 422 `scan_incomplete` |
| `error` | Scanner or transfer failure | HTTP 503 `scan_unavailable` |

A `no_detection` report cannot rule out every threat.
Keep format checks, sandboxing and decompression limits enabled. Coverage depends
on the file types and limits supported by ClamAV. The supplied configuration
enables alerts for encryption and exceeded scan limits. Do not substitute a
daemon with silent limit handling.

The worker accepts up to 100 MiB. The database must be at most 72 hours old.
The memory cache holds at most 512 negative detections for five minutes. Each
lookup checks the live database, the authenticated client scope, policy and
digest. Failed and incomplete checks are never cached.

## Deployment

The [Standalone profile](https://github.com/tileforge/octoconv/blob/main/deploy/standalone/README.md#antivirus-profile) runs three processes from
the same image. FreshClam updates signatures, clamd reads them without network
access, and `antivirus-worker` connects to Core using mutual TLS and [Worker Protocol v2](https://github.com/tileforge/octoconv/blob/main/docs/WORKER-PROTOCOL.md).
Only the worker can read its identity. Only FreshClam has a writable signature
volume. No ClamAV TCP port is published.

Allow outbound HTTPS and DNS for FreshClam. From `deploy/standalone`, check
`docker compose ps antivirus antivirus-updates antivirus-daemon` and
`docker compose logs antivirus-updates` before enabling a policy. Budget up to 4 GiB
for clamd, including signature reloads. The [manifest](schema/manifest-antivirus.json)
is for the private `octoconv.scan.antivirus` capability. One assignment carries
one signed input URL and one signed JSON output URL. The worker verifies the
source digest and streams content to `/scan/clamd.sock`. Use an absolute
`ANTIVIRUS_CLAMD_SOCKET` for a different local socket. Configure that daemon to run in UTC because
its VERSION reply has no timezone field.

## Development

Run `mise run test` and `mise run lint`. To exercise a disposable daemon with the
provided configuration, set `TEST_CLAMD_SOCKET` and run
`go test -count=1 -tags integration ./internal/antivirus -run TestClamdLive`. The integration
test includes the harmless EICAR marker, a nested archive and plain text.

## License

This repository does not specify a project license.
