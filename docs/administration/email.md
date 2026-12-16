---
title: Email
description: Sender address, notification templates, and test delivery for GiftManager email.
---

GiftManager sends two transactional notifications, both optional:

1. a message to a buyer when a gift idea they already bought is deleted;
2. a message to each participant when a Secret Santa pool is created.

Email delivery is configured with environment variables. The admin page controls the sender
address, the templates, and a test send.

## Providers

`EMAIL_PROVIDER` selects the backend. There is no automatic fallback.

| Provider            | Required configuration                                                                                |
| ------------------- | ----------------------------------------------------------------------------------------------------- |
| `mailjet` (default) | `MAILJET_API_KEY`, `MAILJET_API_SECRET`, and `SYSTEM_EMAIL`.                                          |
| `smtp`              | `SMTP_HOST`, `SMTP_PORT`, `SMTP_SECURITY`, a sender, and SMTP credentials if the relay requires them. |

See [Configuration](../getting-started/configuration.md#email) for the complete variable list.

SMTP specifics:

- `SMTP_SECURITY` is `starttls` (default), `ssl`, or `none`.
- Certificates and hostnames are always verified.
- Authentication requires both `SMTP_USERNAME` and `SMTP_PASSWORD` (or `SMTP_PASSWORD_FILE`).
- Authentication is refused when `SMTP_SECURITY=none`.
- Do not set both `SMTP_PASSWORD` and `SMTP_PASSWORD_FILE`.

:::caution[No fallback and no retries]
If `EMAIL_PROVIDER=mailjet` and the API keys are missing, the application does not contact
Mailjet and reports that the message was not accepted. A failed notification is never retried.
:::

## Email settings page

Open **Admin Dashboard → Email Settings** (`/edit_email_settings`).

### System Email (Sender)

The **From** address used for every notification. Use an address your provider authorizes.

- If `SYSTEM_EMAIL` is set as an environment variable, it overrides the value saved here.
- Saving applies immediately; no restart is needed for the sender address.

### Deleted-Idea Notification

Sent to the buyer when an idea they purchased is deleted.

| Field   | Placeholder   |
| ------- | ------------- |
| Subject | none          |
| Body    | `{idea_name}` |

If the body contains an invalid placeholder, the application logs a warning and falls back to
the built-in message rather than failing the deletion.

### Secret Santa Pool Notification

Sent to each participant when a pool is created.

| Field   | Placeholders                                       |
| ------- | -------------------------------------------------- |
| Subject | `{pool_name}`, `{recipient_name}`, `{giftee_name}` |
| Body    | `{pool_name}`, `{recipient_name}`, `{giftee_name}` |

The form rejects any other placeholder and rejects malformed braces. Include `{giftee_name}` to
tell each participant who they are buying for; omit it to keep the assignment visible only after
signing in.

### Saving

The page uses a per-session CSRF token. If a submission is rejected with a message asking you to
reload, the form token has expired: reload the page and try again.

## Test delivery

The **Test Email Delivery** form sends a harmless message using the currently configured
provider.

:::steps
1. Save any sender change first.
2. Enter a recipient address.
3. Select **Send Test Email**.
4. Read the notice at the top of the page.
:::

| Notice                                    | Meaning                                                                                                   |
| ----------------------------------------- | --------------------------------------------------------------------------------------------------------- |
| Test email accepted by server             | The server accepted the message. Check the inbox and spam folder; acceptance does not guarantee delivery. |
| Email provider did not accept the message | The provider refused it. Check provider settings and the sender address.                                  |
| Email configuration is invalid            | A required value is missing or contradictory (sender, recipient, host, port, password options).           |
| Email delivery failed (error type)        | A connection or login problem. Check the server logs.                                                     |

## Reliability

- A failed notification never blocks deleting an idea or creating a Secret Santa pool.
- There is no retry queue; a failed message is not resent.
- Logs record only the error type, never passwords, recipient addresses, or message contents.

## Related pages

::linkbutton[Secret Santa]{href="../features/secret-santa.md"}

::linkbutton[Configuration]{href="../getting-started/configuration.md" variant="secondary"}
