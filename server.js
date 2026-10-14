const path = require("node:path");
const fs = require("node:fs");
const crypto = require("node:crypto");
const express = require("express");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const bcrypt = require("bcryptjs");
const Database = require("better-sqlite3");

const app = express();
const port = Number(process.env.PORT) || 3000;
const databasePath = process.env.BELLA_DB_PATH
    ? path.resolve(process.env.BELLA_DB_PATH)
    : path.join(__dirname, "data", "bella-cucina.sqlite");

fs.mkdirSync(path.dirname(databasePath), { recursive: true });

const database = new Database(databasePath);
database.pragma("journal_mode = WAL");
database.pragma("foreign_keys = ON");
database.exec(`
    CREATE TABLE IF NOT EXISTS bookings (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL CHECK(length(name) BETWEEN 2 AND 100),
        email TEXT NOT NULL CHECK(length(email) <= 254),
        phone TEXT NOT NULL CHECK(length(phone) BETWEEN 7 AND 24),
        guests INTEGER NOT NULL CHECK(guests BETWEEN 1 AND 20),
        booking_date TEXT NOT NULL,
        booking_time TEXT NOT NULL,
        notes TEXT NOT NULL DEFAULT '' CHECK(length(notes) <= 1000),
        status TEXT NOT NULL DEFAULT 'pending',
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS messages (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL CHECK(length(name) BETWEEN 2 AND 100),
        email TEXT NOT NULL CHECK(length(email) <= 254),
        message TEXT NOT NULL CHECK(length(message) BETWEEN 2 AND 2000),
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL CHECK(length(name) BETWEEN 2 AND 100),
        email TEXT NOT NULL UNIQUE CHECK(length(email) <= 254),
        password_hash TEXT NOT NULL,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS sessions (
        token_hash TEXT PRIMARY KEY,
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        expires_at INTEGER NOT NULL
    );
`);

const sessionDurationMs = 7 * 24 * 60 * 60 * 1000;
const sessionCookieName = "bella_session";
const dummyPasswordHash = bcrypt.hashSync("not-a-real-user-password", 12);

class HttpError extends Error {
    constructor(status, message) {
        super(message);
        this.status = status;
    }
}

function requiredString(body, field, maximumLength) {
    const value = body[field];
    if (typeof value !== "string") {
        throw new HttpError(400, `Please provide a valid ${field}.`);
    }

    const trimmed = value.trim();
    if (!trimmed || trimmed.length > maximumLength) {
        throw new HttpError(400, `Please provide a valid ${field}.`);
    }

    return trimmed;
}

function optionalString(body, field, maximumLength) {
    const value = body[field] ?? "";
    if (typeof value !== "string" || value.trim().length > maximumLength) {
        throw new HttpError(400, `Please provide a valid ${field}.`);
    }

    return value.trim();
}

function validateEmail(email) {
    if (email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
        throw new HttpError(400, "Please provide a valid email address.");
    }
}

function normalizedEmail(body) {
    const email = requiredString(body, "email", 254).toLowerCase();
    validateEmail(email);
    return email;
}

function requiredPassword(body) {
    const password = body.password;
    if (
        typeof password !== "string"
        || !password.trim()
        || Buffer.byteLength(password, "utf8") > 72
    ) {
        throw new HttpError(400, "Please provide a valid password of no more than 72 UTF-8 bytes.");
    }
    return password;
}

function sessionTokenHash(token) {
    return crypto.createHash("sha256").update(token).digest("hex");
}

function cookieValue(request, cookieName) {
    const cookieHeader = request.headers.cookie || "";
    for (const part of cookieHeader.split(";")) {
        const separator = part.indexOf("=");
        if (separator < 0 || part.slice(0, separator).trim() !== cookieName) {
            continue;
        }
        return part.slice(separator + 1).trim();
    }
    return null;
}

function setSessionCookie(response, token) {
    const attributes = [
        `${sessionCookieName}=${encodeURIComponent(token)}`,
        "Path=/",
        "HttpOnly",
        "SameSite=Lax",
        `Max-Age=${Math.floor(sessionDurationMs / 1000)}`
    ];
    if (process.env.NODE_ENV === "production") {
        attributes.push("Secure");
    }
    response.setHeader("Set-Cookie", attributes.join("; "));
}

function clearSessionCookie(response) {
    const attributes = [
        `${sessionCookieName}=`,
        "Path=/",
        "HttpOnly",
        "SameSite=Lax",
        "Max-Age=0"
    ];
    if (process.env.NODE_ENV === "production") {
        attributes.push("Secure");
    }
    response.setHeader("Set-Cookie", attributes.join("; "));
}

function createSession(request, userId, response) {
    const previousToken = cookieValue(request, sessionCookieName);
    if (previousToken && /^[A-Za-z0-9_-]{40,50}$/.test(previousToken)) {
        database.prepare("DELETE FROM sessions WHERE token_hash = ?")
            .run(sessionTokenHash(previousToken));
    }

    const token = crypto.randomBytes(32).toString("base64url");
    const expiresAt = Date.now() + sessionDurationMs;
    database.prepare("DELETE FROM sessions WHERE expires_at <= ?").run(Date.now());
    database.prepare(`
        INSERT INTO sessions (token_hash, user_id, expires_at)
        VALUES (?, ?, ?)
    `).run(sessionTokenHash(token), userId, expiresAt);
    setSessionCookie(response, token);
}

function currentUser(request) {
    const token = cookieValue(request, sessionCookieName);
    if (!token) {
        return null;
    }
    if (!/^[A-Za-z0-9_-]{40,50}$/.test(token)) {
        return null;
    }

    const session = database.prepare(`
        SELECT users.id, users.name, users.email, sessions.token_hash
        FROM sessions
        JOIN users ON users.id = sessions.user_id
        WHERE sessions.token_hash = ? AND sessions.expires_at > ?
    `).get(sessionTokenHash(token), Date.now());
    return session || null;
}

function validateBody(body) {
    if (!body || typeof body !== "object" || Array.isArray(body)) {
        throw new HttpError(400, "Please submit a valid form.");
    }
}

function localDateString(date) {
    const year = date.getFullYear();
    const month = String(date.getMonth() + 1).padStart(2, "0");
    const day = String(date.getDate()).padStart(2, "0");
    return `${year}-${month}-${day}`;
}

app.disable("x-powered-by");
app.use(helmet({
    contentSecurityPolicy: {
        directives: {
            defaultSrc: ["'self'"],
            baseUri: ["'self'"],
            connectSrc: ["'self'"],
            fontSrc: ["'self'"],
            formAction: ["'self'"],
            frameAncestors: ["'self'"],
            frameSrc: ["https://www.google.com"],
            imgSrc: ["'self'", "data:", "https://images.unsplash.com"],
            objectSrc: ["'none'"],
            scriptSrc: ["'self'"],
            styleSrc: ["'self'"],
            upgradeInsecureRequests: []
        }
    }
}));
app.use(express.json({ limit: "10kb" }));

const formLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 10,
    standardHeaders: "draft-7",
    legacyHeaders: false,
    message: { error: "Too many requests. Please try again later." }
});
const authLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 10,
    standardHeaders: "draft-7",
    legacyHeaders: false,
    message: { error: "Too many sign-in attempts. Please try again later." }
});

app.get("/api/health", (request, response) => {
    response.json({ status: "ok" });
});

app.post("/api/auth/signup", authLimiter, async (request, response, next) => {
    try {
        validateBody(request.body);

        const name = requiredString(request.body, "name", 100);
        if (name.length < 2) {
            throw new HttpError(400, "Name must be at least 2 characters.");
        }

        const email = normalizedEmail(request.body);
        const password = requiredPassword(request.body);
        if (password.length < 8) {
            throw new HttpError(400, "Password must be at least 8 characters and no more than 72 UTF-8 bytes.");
        }

        const passwordHash = await bcrypt.hash(password, 12);
        const result = database.prepare(`
            INSERT INTO users (name, email, password_hash)
            VALUES (?, ?, ?)
            ON CONFLICT(email) DO NOTHING
        `).run(name, email, passwordHash);
        if (result.changes === 0) {
            throw new HttpError(409, "An account with this email already exists. Please sign in instead.");
        }

        createSession(request, result.lastInsertRowid, response);
        response.status(201).json({
            success: true,
            user: { name, email },
            message: "Your account is ready. Welcome to Bella Cucina!"
        });
    } catch (error) {
        next(error);
    }
});

app.post("/api/auth/login", authLimiter, async (request, response, next) => {
    try {
        validateBody(request.body);

        const email = normalizedEmail(request.body);
        const password = requiredPassword(request.body);
        const user = database.prepare(`
            SELECT id, name, email, password_hash
            FROM users
            WHERE email = ?
        `).get(email);

        const passwordHash = user ? user.password_hash : dummyPasswordHash;
        const passwordMatches = await bcrypt.compare(password, passwordHash);
        if (!user || !passwordMatches) {
            throw new HttpError(401, "Email or password is incorrect.");
        }

        createSession(request, user.id, response);
        response.json({
            success: true,
            user: { name: user.name, email: user.email },
            message: `Welcome back, ${user.name}!`
        });
    } catch (error) {
        next(error);
    }
});

app.get("/api/auth/me", (request, response) => {
    const user = currentUser(request);
    if (!user) {
        response.json({ user: null });
        return;
    }
    response.json({ user: { name: user.name, email: user.email } });
});

app.post("/api/auth/logout", (request, response) => {
    const token = cookieValue(request, sessionCookieName);
    if (token && /^[A-Za-z0-9_-]{40,50}$/.test(token)) {
        database.prepare("DELETE FROM sessions WHERE token_hash = ?")
            .run(sessionTokenHash(token));
    }
    clearSessionCookie(response);
    response.json({ success: true, message: "You have been signed out." });
});

app.post("/api/bookings", formLimiter, (request, response, next) => {
    try {
        validateBody(request.body);

        const name = requiredString(request.body, "name", 100);
        if (name.length < 2) {
            throw new HttpError(400, "Name must be at least 2 characters.");
        }

        const email = requiredString(request.body, "email", 254);
        validateEmail(email);

        const phone = requiredString(request.body, "phone", 24);
        const digits = phone.replace(/\D/g, "");
        if (!/^[+()\d .-]+$/.test(phone) || digits.length < 7) {
            throw new HttpError(400, "Please provide a valid phone number.");
        }

        const guests = Number(request.body.guests);
        if (!Number.isInteger(guests) || guests < 1 || guests > 20) {
            throw new HttpError(400, "Guest count must be between 1 and 20.");
        }

        const date = requiredString(request.body, "date", 10);
        const parsedDate = new Date(`${date}T00:00:00.000Z`);
        if (
            !/^\d{4}-\d{2}-\d{2}$/.test(date)
            || Number.isNaN(parsedDate.getTime())
            || parsedDate.toISOString().slice(0, 10) !== date
            || date < localDateString(new Date())
        ) {
            throw new HttpError(400, "Please choose a valid date that is not in the past.");
        }

        const time = requiredString(request.body, "time", 5);
        if (!/^([01]\d|2[0-3]):[0-5]\d$/.test(time)) {
            throw new HttpError(400, "Please provide a valid reservation time.");
        }

        const notes = optionalString(request.body, "notes", 1000);
        const result = database.prepare(`
            INSERT INTO bookings (name, email, phone, guests, booking_date, booking_time, notes)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        `).run(name, email, phone, guests, date, time, notes);

        response.status(201).json({
            success: true,
            id: result.lastInsertRowid,
            message: "Your reservation request has been received. We will contact you to confirm."
        });
    } catch (error) {
        next(error);
    }
});

app.post("/api/messages", formLimiter, (request, response, next) => {
    try {
        validateBody(request.body);

        const name = requiredString(request.body, "name", 100);
        if (name.length < 2) {
            throw new HttpError(400, "Name must be at least 2 characters.");
        }

        const email = requiredString(request.body, "email", 254);
        validateEmail(email);

        const message = requiredString(request.body, "message", 2000);
        if (message.length < 2) {
            throw new HttpError(400, "Message must be at least 2 characters.");
        }

        const result = database.prepare(`
            INSERT INTO messages (name, email, message)
            VALUES (?, ?, ?)
        `).run(name, email, message);

        response.status(201).json({
            success: true,
            id: result.lastInsertRowid,
            message: "Your message has been sent. Thank you for contacting us."
        });
    } catch (error) {
        next(error);
    }
});

app.use("/api", (request, response) => {
    response.status(404).json({ error: "API endpoint not found." });
});

const publicFiles = new Set([
    "/",
    "/index.html",
    "/menu.html",
    "/gallery.html",
    "/contact.html",
    "/signin.html",
    "/signup.html",
    "/style.css",
    "/app.js"
]);

app.use((request, response, next) => {
    if (!publicFiles.has(request.path)) {
        response.status(404).type("text/plain").send("Not found.");
        return;
    }
    next();
});

app.use(express.static(__dirname));

app.use((error, request, response, next) => {
    if (response.headersSent) {
        next(error);
        return;
    }

    if (error instanceof HttpError) {
        response.status(error.status).json({ error: error.message });
        return;
    }

    if (error instanceof SyntaxError && error.status === 400 && "body" in error) {
        response.status(400).json({ error: "Please submit valid JSON." });
        return;
    }

    console.error("Request failed:", error);
    response.status(500).json({ error: "Something went wrong. Please try again later." });
});

if (require.main === module) {
    app.listen(port, "127.0.0.1", () => {
        console.log(`Bella Cucina is running at http://localhost:${port}`);
    });
}

module.exports = { app, database };
