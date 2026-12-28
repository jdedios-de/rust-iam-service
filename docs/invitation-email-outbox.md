# Invitation email delivery and transactional outbox

**Implementation status:** Invitation lifecycle, operational retry/retention, Task 10 actor/organization abuse limits, transactional pending-invitation quota, and fenced/renewed outbox leases are implemented and merged in main.  
**Related documents:** [Authorization and RBAC](authorization-rbac-design.md), [Platform administrator operations](platform-admin-operations.md), [Protected API v1](protected-api-v1.md).

The application defines a provider-independent email-delivery port. Infrastructure currently implements it with a Brevo SMTP adapter and an encrypted PostgreSQL outbox processed by an in-process worker.

## Configuration

Invitation delivery is optional in development. If SMTP delivery is enabled, supply all of the following settings together:

| Variable | Required when enabled | Description |
|---|---:|---|
| INVITATION_PAYLOAD_ENCRYPTION_KEY | yes | 32-byte AES-256 key encoded as 64 hexadecimal characters |
| INVITATION_URL_BASE | yes | Base URL for the invitation acceptance page |
| BREVO_SMTP_HOST | yes | Brevo SMTP hostname |
| BREVO_SMTP_PORT | yes | 465 (implicit TLS) |
| BREVO_SMTP_USERNAME | yes | Brevo SMTP login |
| BREVO_SMTP_PASSWORD | yes | Brevo SMTP credential |
| BREVO_SENDER_EMAIL | yes | Verified sender address |
| EMAIL_OUTBOX_MAX_ATTEMPTS | no | Maximum attempts before terminal failure; default 8 |

Generate an encryption key:

    openssl rand -hex 32

Store the key and SMTP credentials in a deployment secret manager or protected environment configuration. Do not commit them to source control or expose them in CI logs. Local Compose configuration reads these values from the ignored .env file.

The URL base must use HTTPS. HTTP is accepted only when the URL authority's host is exactly `localhost` (an optional port is allowed); lookalike hosts such as `localhost.attacker.example`, user-info authorities, and malformed hosts are rejected. This exception is intended only for local development. The SMTP adapter currently requires implicit TLS on port 465. If any SMTP setting is supplied, all SMTP settings must be supplied. The encryption key and invitation URL base are required when SMTP delivery is enabled.

## Delivery lifecycle

1. The invitation use case generates a cryptographically random 256-bit bearer token.
2. The invitations table stores only the token's SHA-256 hash (32 bytes).
3. The email message and invitation link are serialized and encrypted with AES-256-GCM. The encrypted envelope contains a format version, random 96-bit nonce, and authenticated ciphertext.
4. The invitation row and encrypted email_outbox row are inserted in the same PostgreSQL transaction, including the required audit write.
5. The worker claims due rows using FOR UPDATE SKIP LOCKED, increments the attempt count, creates a unique claim/fencing token, and sets a three-minute processing lease. While SMTP delivery is active, it renews the lease every 30 seconds. Every completion, retry, and failure update is conditional on the current claim token, so an expired worker cannot overwrite a newer worker's state.
6. The worker decrypts the message in memory and sends it through the EmailDelivery port. It does not log the recipient, body, token, or credentials.
7. Successful delivery changes the row to sent, erases the encrypted payload, and records payload_erased_at.
8. SMTP DNS lookup is bounded to five seconds, TCP connection establishment to five seconds, individual socket reads/writes to three seconds, and the complete SMTP socket session to 60 seconds. Transient provider/network failures are retried with exponential backoff starting at 30 seconds and capped at one hour. The configured attempt limit moves exhausted messages to failed. Permanent SMTP rejections fail immediately.
9. Expired processing leases become eligible for another claim after a process/worker crash.

The invitation URL carries its bearer token in the URL fragment (#token=...). Browsers do not include fragments in HTTP requests. The acceptance page must read the fragment and submit the token in the request body; it must not log the fragment or the full invitation URL.

Invitation validity is seven days from creation, not delivery. Delivery retries and manual outbox retries do not extend expiry. The worker checks that an invitation is still pending and unexpired when claiming and immediately before sending. If the final check fails, the outbox row is failed with an internal inactive-invitation code and its encrypted payload is erased. A revocation can still race after the final check; acceptance always checks database state and rejects revoked/expired tokens.

## Delivery guarantees

The outbox provides durable, retryable, **at-least-once** delivery. SMTP cannot participate in the PostgreSQL transaction. If the provider accepts a message but the process crashes before the database records sent, the message may be delivered again after lease expiry. Claim tokens prevent stale workers from mutating a row after another worker has reclaimed it, and lease renewal prevents ordinary long-running sends from being reclaimed while active. SMTP's external side effect still cannot be made atomic with PostgreSQL; duplicates remain possible after an ambiguous provider/database failure. Invitation acceptance remains single-use, so a duplicate email does not make the invitation reusable.

Invitation creation additionally has atomic Redis limits of 10 per authenticated actor per hour and 100 per organization per hour, on top of the existing five-per-minute IP limit. PostgreSQL serializes pending-invitation quota checks per organization and caps active pending invitations at 500. Redis keys contain SHA-256 hashes of actor/organization identifiers rather than raw identifiers.

The worker runs inside each application process only when SMTP settings, encryption key, and invitation URL are configured. Multiple app instances are supported by PostgreSQL row locking and SKIP LOCKED. Without complete SMTP configuration, the worker remains disabled; invitations can be persisted but email will not be sent. Configure and monitor delivery before enabling invitation onboarding in production.

## Task 8 operational controls

The offline platform_admin_operations binary supports manual retry for a failed message when:
- The outbox row is in failed state.
- Its encrypted payload is still present.
- Its invitation remains pending and unexpired.
- An active platform-administrator identity authorizes the retry.

Manual retry is audited. It cannot revive expired, revoked, or accepted invitations. Retention cleanup removes sent messages after 30 days and failed messages after 90 days; pending and processing messages are retained. The audit chain is independent of outbox cleanup.

See [Platform administrator operations](platform-admin-operations.md) for the exact command and operational controls.

## Security and key management

- The encryption key is separate from the database and must be backed up securely. Losing it makes queued ciphertext unreadable.
- Key rotation requires a planned re-encryption of all pending/failed rows before removing the old key; automatic multi-key rotation is not implemented.
- Never add invitation tokens, full invitation URLs, SMTP credentials, email bodies, decrypted payloads, or raw provider responses to logs, traces, metrics, or audit details.
- SMTP responses are reduced to bounded internal error codes before persistence.
- Successful delivery erases the encrypted payload. Failed rows retain ciphertext only for the documented operational retry/retention lifecycle.
