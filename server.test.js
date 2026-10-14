const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { after, before, test } = require("node:test");

const testDirectory = fs.mkdtempSync(path.join(os.tmpdir(), "bella-cucina-test-"));
process.env.BELLA_DB_PATH = path.join(testDirectory, "test.sqlite");

const { app, database } = require("./server");
let server;
let baseUrl;

before(async () => {
    server = app.listen(0, "127.0.0.1");
    await new Promise((resolve) => server.once("listening", resolve));
    baseUrl = `http://127.0.0.1:${server.address().port}`;
});

after(async () => {
    await new Promise((resolve, reject) => {
        server.close((error) => error ? reject(error) : resolve());
    });
    database.close();
    fs.rmSync(testDirectory, { recursive: true, force: true });
});

test("health check reports that the API is ready", async () => {
    const response = await fetch(`${baseUrl}/api/health`);
    assert.equal(response.status, 200);
    assert.deepEqual(await response.json(), { status: "ok" });
});

test("private backend files are not served to website visitors", async () => {
    const response = await fetch(`${baseUrl}/server.js`);
    assert.equal(response.status, 404);
});

test("sign-up, sign-in, and sign-out manage a hashed-password account session", async () => {
    const signupResponse = await fetch(`${baseUrl}/api/auth/signup`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
            name: "Morgan Guest",
            email: "MORGAN@example.com",
            password: "a-long-test-password"
        })
    });
    const signupResult = await signupResponse.json();
    const signupCookie = signupResponse.headers.get("set-cookie");

    assert.equal(signupResponse.status, 201);
    assert.equal(signupResult.user.email, "morgan@example.com");
    assert.match(signupCookie, /HttpOnly/i);
    assert.match(signupCookie, /SameSite=Lax/i);

    const storedUser = database.prepare("SELECT password_hash FROM users WHERE email = ?")
        .get("morgan@example.com");
    assert.match(storedUser.password_hash, /^\$2[aby]\$/);
    assert.notEqual(storedUser.password_hash, "a-long-test-password");

    const duplicateResponse = await fetch(`${baseUrl}/api/auth/signup`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
            name: "Morgan Guest",
            email: "morgan@example.com",
            password: "a-long-test-password"
        })
    });
    assert.equal(duplicateResponse.status, 409);

    const sessionCookie = signupCookie.split(";")[0];
    const accountResponse = await fetch(`${baseUrl}/api/auth/me`, {
        headers: { Cookie: sessionCookie }
    });
    assert.deepEqual((await accountResponse.json()).user, {
        name: "Morgan Guest",
        email: "morgan@example.com"
    });

    const logoutResponse = await fetch(`${baseUrl}/api/auth/logout`, {
        method: "POST",
        headers: { Cookie: sessionCookie }
    });
    assert.equal(logoutResponse.status, 200);
    assert.equal(logoutResponse.headers.get("set-cookie").includes("Max-Age=0"), true);

    const signedOutResponse = await fetch(`${baseUrl}/api/auth/me`, {
        headers: { Cookie: sessionCookie }
    });
    assert.deepEqual((await signedOutResponse.json()).user, null);

    const loginResponse = await fetch(`${baseUrl}/api/auth/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
            email: "morgan@example.com",
            password: "a-long-test-password"
        })
    });
    assert.equal(loginResponse.status, 200);
    assert.equal((await loginResponse.json()).user.email, "morgan@example.com");
});

test("sign-in rejects an incorrect password without exposing account details", async () => {
    const response = await fetch(`${baseUrl}/api/auth/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
            email: "morgan@example.com",
            password: "incorrect-password"
        })
    });

    assert.equal(response.status, 401);
    assert.deepEqual(await response.json(), { error: "Email or password is incorrect." });
});

test("sign-up rejects passwords below the minimum length", async () => {
    const response = await fetch(`${baseUrl}/api/auth/signup`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
            name: "Short Password",
            email: "short@example.com",
            password: "short"
        })
    });

    assert.equal(response.status, 400);
    assert.match((await response.json()).error, /password/i);
    assert.equal(database.prepare("SELECT COUNT(*) AS count FROM users WHERE email = ?")
        .get("short@example.com").count, 0);
});

test("valid reservation requests are stored", async () => {
    const response = await fetch(`${baseUrl}/api/bookings`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
            name: "Taylor Guest",
            email: "taylor@example.com",
            phone: "+1 555 123 4567",
            guests: "4",
            date: "2099-06-15",
            time: "19:30",
            notes: "Window seat if available"
        })
    });
    const result = await response.json();

    assert.equal(response.status, 201);
    assert.equal(result.success, true);
    assert.equal(database.prepare("SELECT COUNT(*) AS count FROM bookings").get().count, 1);
});

test("invalid reservation requests are rejected without storage", async () => {
    const response = await fetch(`${baseUrl}/api/bookings`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
            name: "Taylor Guest",
            email: "not-an-email",
            phone: "+1 555 123 4567",
            guests: 4,
            date: "2099-06-15",
            time: "19:30"
        })
    });
    const result = await response.json();

    assert.equal(response.status, 400);
    assert.match(result.error, /email/i);
    assert.equal(database.prepare("SELECT COUNT(*) AS count FROM bookings").get().count, 1);
});

test("valid contact messages are stored", async () => {
    const response = await fetch(`${baseUrl}/api/messages`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
            name: "Taylor Guest",
            email: "taylor@example.com",
            message: "Could you tell me about today's specials?"
        })
    });
    const result = await response.json();

    assert.equal(response.status, 201);
    assert.equal(result.success, true);
    assert.equal(database.prepare("SELECT COUNT(*) AS count FROM messages").get().count, 1);
});
