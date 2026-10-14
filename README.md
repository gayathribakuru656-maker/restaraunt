# Bella Cucina

Restaurant website with an Express API for table reservation requests, contact messages, and customer accounts. Submitted forms and accounts are stored in a local SQLite database.

## Requirements

- Node.js 20 or newer
- npm

## Run locally

From this folder, install dependencies and start the server:

```powershell
npm install
npm start
```

Then open <http://localhost:3000>. Use the website from the local server rather than opening the HTML files directly so its forms can reach the backend.

The server creates `data/bella-cucina.sqlite` automatically. Set `BELLA_DB_PATH` to use a different database path, or set `PORT` to change the port.

## API

- `GET /api/health` — server health check
- `POST /api/auth/signup` — creates an account and signs the user in
- `POST /api/auth/login` — signs an existing user in
- `GET /api/auth/me` — returns the current signed-in account
- `POST /api/auth/logout` — revokes the current session
- `POST /api/bookings` — validates and stores reservation requests
- `POST /api/messages` — validates and stores contact messages

Passwords are hashed with bcrypt before storage. Sign-in sessions use random, expiring tokens stored by hash in SQLite and sent in HttpOnly, SameSite cookies. Signup and sign-in are limited to 10 attempts per IP per 15 minutes. Form endpoints validate input and return JSON success or error messages.

New users can create an account on `signup.html` or sign in on `signin.html`. The navigation shows account links while signed out and a greeting/sign-out button while signed in.

Run the automated API tests with:

```powershell
npm test
```
