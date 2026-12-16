---
title: Secret Santa
description: Draw names, respect exclusions, avoid previous pairings, and export assignments.
---

The Secret Santa manager draws gift assignments for a group of people while respecting
exclusions and, optionally, avoiding pairings from previous years. It supports automatic
generation and fully manual assignment.

Open **Admin Dashboard → Secret Santa** (`/secret_santa`). The page requires administrator
rights.

## Creating a pool

:::steps
1. **Name the pool.** Use only letters, numbers, dashes, and underscores — for example
   `christmas2026` or `family-2026`. The name must be unique.
2. **Select participants.** Choose at least two existing accounts. Duplicate selections and
   unknown usernames are rejected.
3. **Add exclusions, if needed.** Excluding Alice and Bob prevents both directions. See below.
4. **Add instructions.** Optional text such as a budget or exchange date, shown to participants.
5. **Choose Generate or Manual mode**, then save the pool.
:::

### Pool name

The pool name identifies the exchange and must be unique. Use only letters, numbers, dashes,
and underscores.

### Participants

Select at least two existing accounts. Duplicate selections and unknown usernames are rejected.

### Exclusions

Exclusions prevent specific pairs from gifting to each other and apply **in both directions**:
excluding Alice and Bob also prevents Bob from gifting to Alice.

:::note[Exclusions apply in both modes]
Exclusions apply in both Generate and Manual modes. Use them for spouses, siblings, or anyone
who should not be paired.
:::

### Instructions

Optional text such as a budget or an exchange date. Instructions are shown to participants on
their assignment page and stored with the pool metadata.

## Generate mode

The application randomly assigns one giver to each participant, ensuring that:

- nobody gifts to themselves;
- no exclusion is violated;
- each participant gives exactly one gift and receives exactly one gift.

### Previous years

You can upload one or more history files to avoid repeating past pairings.

:::details[Accepted history formats]
- The JSON file downloaded from an earlier pool.
- A JSON object mapping `{"giver": "receiver"}`.
- A JSON list of pairs.
- Plain text with one `alice -> bob` per line. Other separators such as `=>`, `,`, `;`, `:` and
  `-` are also accepted.
:::

Participants found in an uploaded file are ticked automatically. Files are limited to 2 MB and
must be UTF-8 encoded.

The generator first tries to satisfy all exclusions and all uploaded history. If that is
impossible with **Ignore the oldest uploaded years** enabled, it drops the oldest year and
retries. The oldest layers are the first to be relaxed, so a repeated pairing can only ever
occur against the oldest recorded year. The success message reports which years were avoided or
ignored.

## Manual mode

In manual mode you assign each giver to a receiver yourself, using the table or by clicking
people on the graph. The page validates that:

- every participant has a receiver;
- every participant receives exactly one gift;
- nobody is assigned to themselves;
- no exclusion is violated.

Problems are highlighted before the pool can be saved. Manual assignments never fail because of
the random generator, but they can repeat a previous year.

:::caution[Manual pairings can repeat history]
The application warns when a manual pair matches an uploaded history file, but it does not block
the assignment. Check the warning before saving if you want to avoid a repeat.
:::

## Saving and emailing

When the pool is created, assignments are stored in `users.json`:

```json title="users.json"
"assigned_users": {
  "christmas2026": "other-username"
},
"secret_santa_pool_metadata": {
  "christmas2026": {
    "created_at": "2026-12-01T18:00:00",
    "instructions": "Budget: 50. Exchange on the 24th."
  }
}
```

If email is configured, each participant with an email address receives a notification using
the [Secret Santa email template](../administration/email.md). Email delivery is best effort: a
failed email never prevents the pool from being created. Participants without an address are
skipped.

## Downloading and deleting

- **Download** produces a JSON file containing the app name, kind, pool, creation time,
  participants, pairings, and instructions. It is generated on demand and is not stored on the
  server, so download it when the pool is created if you may need it later.
- **Delete** removes the pool's assignments and metadata from `users.json`, so it no longer
  appears to participants. It does not delete any exported pairing file you may have downloaded
  earlier.

:::tip[Keep the export]
The download is generated on demand and is not stored on the server. Save it when you create the
pool if you may need the pairings later.
:::

## Participant view

Participants see this icon on their dashboard:

::image[Secret Santa icon]{src="../assets/secret-santa.svg" caption="The Secret Santa icon on the dashboard."}

The assignment page lists each pool they belong to, the person they are buying for, and the
organizer's instructions.

## Related pages

::linkbutton[Email]{href="../administration/email.md"}

::linkbutton[Users]{href="users.md" variant="secondary"}
