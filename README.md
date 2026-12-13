# Rust local sharing demo

A native Rust server for trying out email/password authentication, shared
rooms, JSON documents, and real-time WebSocket updates. It uses only local
in-memory demo data: there is no Cloudflare account, database, cache, queue, or
other hosted service. All data resets when the process stops.

## Run locally with Axum

Install Rust, then start the server:

```sh
cargo run
```

Open <http://127.0.0.1:3000>. The page is prefilled with the demo login:

- Email: `demo@example.test`
- Password: `DemoPassword123!`
- Room invite code: `demo-room-invite-2026`

Register another temporary account in a second browser window and join the
demo room with the invite code to try live collaboration.

## Run on Cloudflare Workers

Install the `worker-build` binary with `cargo install worker-build`, then start
the Worker locally or deploy it:

```sh
npx wrangler dev
npx wrangler deploy
```

Wrangler serves the UI from `static/` and routes `/api/*` to the Rust Worker.
The API uses in-memory demo state per Worker isolate; it is not durable or
shared between isolates. Room WebSocket updates remain available in the local
Axum server, but require a Durable Object implementation before they can be
used on Cloudflare Workers.

## Demo API

- `POST /api/auth/register` — create an in-memory account and sign in
- `POST /api/auth/login` — sign in and set a local HttpOnly session cookie
- `POST /api/auth/logout` — revoke the current session
- `GET /api/auth/me` — current user
- `GET /api/rooms` — list rooms the user joined
- `POST /api/rooms` — create a room; returns a shareable invite code
- `POST /api/rooms/join` — join with `{"invite_code":"..."}`
- `GET /api/rooms/{room_id}/documents` — list document keys and versions
- `GET /api/rooms/{room_id}/documents/{key}` — read a JSON document
- `PUT /api/rooms/{room_id}/documents/{key}` — create with `{"value":...}`;
  include `expected_version` to update an existing document
- `GET /api/rooms/{room_id}/connect` — authenticated WebSocket for room updates
- `GET /health` — local server health
- `GET /api/health` — JSON Worker health check
- `POST /api/test` — echo a JSON request body

Passwords are hashed with Argon2id and session tokens are random and stored as
hashes. This intentionally remains a demo: data and sessions are memory-only,
the session cookie is intended for local HTTP use, and there is no email
verification or password reset. Do not use it to store real user data.
