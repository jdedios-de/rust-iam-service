# Invitation email delivery

Task 7 adds a provider-independent application email port, a Brevo SMTP adapter, an encrypted PostgreSQL outbox, and an in-process delivery worker.

## Configuration

The following settings are optional when invitation email delivery is not enabled. Configure all SMTP settings together to enable the worker:

| Variable | Required when enabled | Description |
|---|---:|---|
| `INVITATION_PAYLOAD_ENCRYPTION_KEY` | yes | 32-byte AES-256 key encoded as 64 hexadecimal characters |
| `INVITATION_URL_BASE` | yes | HTTPS invitation acceptance page base URL |
| `BREVO_SMTP_HOST` | yes | Brevo SMTP hostname (normally `smtp-relay.brevo.com`) |
| `BREVO_SMTP_PORT` | yes | `465` (implicit TLS) |
| `BREVO_SMTP_USERNAME` | yes | Brevo SMTP login |
| `BREVO_SMTP_PASSWORD` | yes | Brevo SMTP key/password |
| `BREVO_SENDER_EMAIL` | yes | Verified sender address |
| `EMAIL_OUTBOX_MAX_ATTEMPTS` | no | Maximum attempts before terminal failure; defaults to `8` |

Generate a new encryption key with:

```bash
openssl rand -hex 32
```

Store the key and SMTP credentials in the deployment secret manager or protected environment configuration. Do not commit them to `.env`, Compose files, source control, or CI logs. The Compose file passes these variables to the application container; local Compose users can place them in their ignored `.env` file.

The URL base must use HTTPS. HTTP is accepted only for localhost development. The SMTP adapter currently uses implicit TLS on port 465.

## Delivery lifecycle

1. The invitation use case generates a cryptographically random 256-bit token and stores only its SHA-256 hash in `invitations`.
2. The email message (including the invitation URL) is serialized and encrypted using AES-256-GCM. The envelope contains a format version, random 96-bit nonce, and authenticated ciphertext.
3. The invitation row and encrypted outbox row are inserted in the same PostgreSQL transaction. If either insert or the audit write fails, neither record is committed.
4. The worker claims due rows with `FOR UPDATE SKIP LOCKED`, increments the attempt count, and places a five-minute processing lease on the row.
5. The worker decrypts the message in memory and sends it through the `EmailDelivery` port. It does not log the recipient, body, token, or credentials.
6. Successful delivery changes the row to `sent`, erases the encrypted payload, and records `payload_erased_at`.
7. Temporary provider/network failures are retried with exponential backoff starting at 30 seconds and capped at one hour. The configured attempt limit moves exhausted messages to `failed`. Permanent SMTP rejections are failed immediately.
8. Expired processing leases are eligible for another worker claim after a process crash.

The invitation link carries its bearer token in the URL fragment (`#token=...`). Browsers do not include fragments in HTTP requests, so reverse proxies and application access logs do not receive the token. The acceptance page must read the fragment and submit the token in the request body; it must not log the fragment. The invitation expiry remains fixed at seven days from creation; retrying delivery does not extend it. The worker checks that an invitation is still pending and unexpired before sending.

## Delivery guarantees and operations

The outbox provides durable, retryable, at-least-once delivery. SMTP cannot provide an atomic transaction with PostgreSQL: if the provider accepts a message but the process crashes before recording `sent`, the message may be delivered again after the lease expires. Invitation acceptance remains single-use, so a duplicate email does not make the invitation reusable.

Failed rows retain their encrypted payload for later operational handling. Successful rows erase it immediately. Retention and privileged manual retry operations are part of Task 8, not this worker implementation. Do not manually edit outbox rows in production; use the future audited operational workflow.

The worker starts inside each application process only when all Brevo SMTP settings, the encryption key, and the invitation URL are configured. Multiple app instances are supported by PostgreSQL row locking and `SKIP LOCKED`. Without complete SMTP configuration, the worker remains disabled and invitations may accumulate in the outbox; configure delivery before enabling invitation creation in a production environment.

## Security notes

- The encryption key is separate from the database and must be backed up securely. Losing it makes queued ciphertext unreadable.
- Key rotation requires a planned re-encryption of all pending/failed rows before removing the old key; automatic multi-key rotation is not part of Task 7.
- Never add invitation tokens, full invitation URLs, SMTP credentials, email bodies, or raw provider responses to logs, traces, metrics, or audit details.
- SMTP responses are reduced to bounded internal error codes before persistence.
