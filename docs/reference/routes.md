---
title: Routes
description: Every HTTP route served by GiftManager and the access level it requires.
---

This is the complete list of HTTP routes served by the Flask application.

## Access legend

| Level      | Meaning                                                                     |
| ---------- | --------------------------------------------------------------------------- |
| **Public** | No session required.                                                        |
| **User**   | A signed-in account is required.                                            |
| **Guest**  | A signed-in guest account is also permitted (otherwise regular users only). |
| **Admin**  | An account with `admin: true` is required.                                  |

:::danger[`/rundl` is public]
`/rundl` is currently public. Restrict it at the reverse proxy if the instance is exposed. See
[Deletion](../administration/deletion.md).
:::

## Application and assets

| Method | Path                  | Access      | Purpose                                                                        |
| ------ | --------------------- | ----------- | ------------------------------------------------------------------------------ |
| GET    | `/`                   | Public      | Redirect to the dashboard, login, or first-time setup.                         |
| GET    | `/manifest.json`      | Public      | PWA manifest.                                                                  |
| GET    | `/sw.js`              | Public      | Service worker (no-cache).                                                     |
| GET    | `/favicon.ico`        | Public      | Redirect to the hosted favicon.                                                |
| GET    | `/avatars/`           | User, Guest | Return a default avatar.                                                       |
| GET    | `/avatars/<filename>` | User, Guest | Serve an avatar from `data/avatars/`; unsafe paths fall back to `avatar1.png`. |

## Authentication

| Method    | Path             | Access | Purpose                                                   |
| --------- | ---------------- | ------ | --------------------------------------------------------- |
| GET, POST | `/login`         | Public | Password login.                                           |
| POST      | `/guest_login`   | Public | Guest password login.                                     |
| GET, POST | `/register`      | Public | Self-registration (when enabled).                         |
| GET       | `/login_oidc`    | Public | Start the OIDC authorization flow.                        |
| GET       | `/auth`          | Public | OIDC callback; validates state and maps claims.           |
| GET, POST | `/setup_profile` | Public | Complete an auto-registered OIDC profile.                 |
| GET       | `/logout`        | Public | Clear the session.                                        |
| GET, POST | `/setupadmin`    | Public | Create the first administrator; only when no users exist. |

## Dashboard and profile

| Method | Path                    | Access      | Purpose                                               |
| ------ | ----------------------- | ----------- | ----------------------------------------------------- |
| GET    | `/dashboard`            | User, Guest | Main dashboard.                                       |
| POST   | `/change_password`      | User        | Change the current password.                          |
| POST   | `/change_email`         | User        | Change the current email.                             |
| POST   | `/change_user_grouping` | User        | Toggle dashboard grouping by family.                  |
| GET    | `/generate_avatar`      | User        | Generate a random SVG avatar and return its filename. |
| POST   | `/change_avatar`        | User        | Upload or select an avatar.                           |
| GET    | `/fetch_og_image`       | Public      | Fetch a link's Open Graph/Twitter image.              |

## Gift ideas

| Method    | Path                                  | Access      | Purpose                                                 |
| --------- | ------------------------------------- | ----------- | ------------------------------------------------------- |
| GET, POST | `/add_idea/`                          | User        | Add an idea (no preselected user).                      |
| GET, POST | `/add_idea/<selected_user_id>`        | User        | Add an idea for a specific person.                      |
| GET, POST | `/edit_idea/<idea_id>`                | User        | Edit an idea the user may modify.                       |
| DELETE    | `/delete_idea/<idea_id>`              | User        | Delete an idea; notifies the buyer if purchased.        |
| POST      | `/mark_as_bought/<idea_id>`           | User, Guest | Mark an idea purchased (JSON body may set `anonymous`). |
| POST      | `/mark_as_not_bought/<idea_id>`       | User, Guest | Undo the current user's purchase.                       |
| GET       | `/user_gift_ideas/<selected_user_id>` | User, Guest | View another person's or shared list's ideas.           |
| GET       | `/my_ideas`                           | User        | Ideas the current user added.                           |
| POST      | `/update_order`                       | User        | Persist drag-and-drop priorities.                       |
| GET       | `/bought_items`                       | User, Guest | Items purchased by the current user.                    |
| GET       | `/noidea`                             | User, Guest | Empty-list page.                                        |

## Users, families, and guests

| Method    | Path                            | Access | Purpose                             |
| --------- | ------------------------------- | ------ | ----------------------------------- |
| GET       | `/admin`                        | Admin  | Admin dashboard.                    |
| GET, POST | `/users`                        | Admin  | Manage regular accounts.            |
| GET, POST | `/add_user`                     | Admin  | Create an account.                  |
| GET, POST | `/families`                     | Admin  | Create groups and assign members.   |
| POST      | `/update_group_assignments`     | Admin  | Save the group membership grid.     |
| GET, POST | `/manage_guest_users`           | Admin  | Create and list guest accounts.     |
| POST      | `/delete_guest_user/<username>` | Admin  | Delete a guest and their purchases. |

## Secret Santa

| Method    | Path                               | Access      | Purpose                                     |
| --------- | ---------------------------------- | ----------- | ------------------------------------------- |
| GET, POST | `/secret_santa`                    | Admin       | Create, list, and delete pools.             |
| GET       | `/secret_santa/export/<pool_name>` | Admin       | Download a pool as JSON.                    |
| GET       | `/secret_santa_assignments`        | User, Guest | View your own assignments and instructions. |

## Shared lists and public links

| Method    | Path                                        | Access       | Purpose                                                  |
| --------- | ------------------------------------------- | ------------ | -------------------------------------------------------- |
| GET, POST | `/manage_shared_lists`                      | User         | Create and list shared lists.                            |
| POST      | `/delete_shared_list/<list_username>`       | User (owner) | Delete a shared list and its ideas.                      |
| POST      | `/edit_shared_list_members/<list_username>` | User (owner) | Replace the member list.                                 |
| GET, POST | `/manage_sharing`                           | User         | Create, toggle, extend, and delete public links.         |
| GET       | `/shared/<token>`                           | Public       | Public view of a shared list (404/410 when unavailable). |
| POST      | `/shared/<token>/mark_bought/<idea_id>`     | Public       | Visitor marks an item purchased (JSON).                  |
| POST      | `/shared/<token>/mark_not_bought/<idea_id>` | Public       | Visitor undoes their own purchase (JSON).                |

## Settings and maintenance

| Method    | Path                                 | Access     | Purpose                                                 |
| --------- | ------------------------------------ | ---------- | ------------------------------------------------------- |
| GET, POST | `/edit_email_settings`               | Admin      | Sender, templates, and test email.                      |
| GET, POST | `/edit_login_message`                | Admin      | Login-page message.                                     |
| GET, POST | `/setup_oidc`                        | Admin      | OIDC non-secret settings.                               |
| GET       | `/setup_advanced`                    | Admin      | Advanced settings page.                                 |
| POST      | `/hide_purchaser`                    | Admin      | Set purchaser privacy mode.                             |
| POST      | `/update_reordering`                 | Admin      | Enable/disable reordering.                              |
| POST      | `/update_images`                     | Admin      | Enable/disable images.                                  |
| POST      | `/update_currency_settings`          | Admin      | Currency symbol and position.                           |
| POST      | `/update_self_registration_settings` | Admin      | Self-registration and joining code.                     |
| POST      | `/update_link_sharing`               | Admin      | Enable/disable public links.                            |
| POST      | `/admin/update_language`             | Admin      | Set interface language (`en`/`fr`).                     |
| GET, POST | `/delete_old_gift_ideas`             | Admin      | Run cleanup and show the result.                        |
| GET, POST | `/change_delete_days`                | Admin      | Set the retention period.                               |
| GET       | `/rundl`                             | **Public** | Run the deletion routine (automation; restrict access). |

## Response notes

- `DELETE /delete_idea/<id>` returns `204` on success and `403` when not permitted.
- `POST /mark_as_not_bought/<id>` returns `204`.
- The public purchase endpoints return JSON: `200` on success, `400` for invalid input, `403`
  when purchases are disallowed or the visitor does not own the purchase, `404` for unknown or
  expired links.
- Most form actions redirect back to a page with a flashed status message.

## Related pages

::linkbutton[Data model]{href="data-model.md"}

::linkbutton[Admin dashboard]{href="../administration/admin-dashboard.md" variant="secondary"}
