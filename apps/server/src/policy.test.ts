import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { test, after } from "node:test";
import { totpCode } from "./auth.js";

const root = mkdtempSync(join(tmpdir(), "veyra-policy-"));
const origin = "https://share.example.test";
Object.assign(process.env, {
  NODE_ENV: "test",
  VEYRA_BASE_URL: origin,
  VEYRA_DATA_DIR: root,
  VEYRA_SECURE_COOKIES: "false",
  VEYRA_SESSION_HOURS: "2",
  VEYRA_MAX_LINK_HOURS: "48",
  VEYRA_MIN_FREE_BYTES: "0",
  VEYRA_SECRET: "unit-test-only-secret-of-at-least-32-bytes",
});
const { buildApp } = await import("./app.js");
const alerts: string[] = [];
const app = buildApp({
  sendDeviceAlert: async (_, recipient) => {
    alerts.push(recipient);
  },
});
const db = new DatabaseSync(join(root, "veyra.db"));
after(async () => {
  db.close();
  await app.close();
  rmSync(root, { recursive: true, force: true });
});
const credentials = {
  email: "policy@example.test",
  password: "example account password",
};
const auth = "/api/v1/auth/";
const cookies = (value: string | string[] | undefined) =>
  [value ?? ""]
    .flat()
    .map((x) => x.split(";")[0]!)
    .join("; ");
const post = (path: string, payload: object = {}, cookie = "") =>
  app.inject({
    method: "POST",
    url: auth + path,
    headers: { cookie, origin },
    payload,
  });
const setup = await post("setup", credentials);
const cookie = cookies(setup.headers["set-cookie"]);
const headers = { cookie };
const first = await post(
  "2fa/setup",
  { password: credentials.password },
  cookie,
);
const code = () => totpCode(first.json().secret);

test("admin enrollment is restricted; HTTPS forces Secure and session policy", async () => {
  assert.equal(setup.statusCode, 201);
  assert.match(String(setup.headers["set-cookie"]), /; Secure/);
  assert.match(String(setup.headers["set-cookie"]), /Max-Age=7200/);
  assert.equal(
    (await app.inject({ url: "/api/v1/admin/users", headers })).statusCode,
    401,
  );
  assert.equal(
    (await app.inject({ url: "/api/v1/me/shares", headers })).statusCode,
    401,
  );
  assert.equal(
    (await post("2fa/confirm", { code: code() }, cookie)).statusCode,
    200,
  );
  assert.equal(
    (await app.inject({ url: "/api/v1/admin/users", headers })).statusCode,
    200,
  );
  assert.equal(
    (await post("2fa/disable", { ...credentials, code: code() }, cookie))
      .statusCode,
    403,
  );
});

test("factor replacement requires existing proof and preserves the active secret until commit", async () => {
  const active = () =>
    db.prepare("SELECT totp_secret,totp_enabled FROM users").get();
  const before = active();
  assert.equal((await post("2fa/setup", credentials, cookie)).statusCode, 401);
  const start = () =>
    post("2fa/setup", { ...credentials, code: code() }, cookie);
  assert.equal((await start()).statusCode, 200);
  assert.equal(
    (await post("2fa/confirm", { code: "not-valid" }, cookie)).statusCode,
    400,
  );
  assert.deepEqual(active(), before);
  assert.equal(
    (await app.inject({ method: "DELETE", url: auth + "2fa/setup", headers }))
      .statusCode,
    200,
  );
  assert.equal(
    (await post("2fa/confirm", { code: code() }, cookie)).statusCode,
    409,
  );
  assert.equal((await start()).statusCode, 200);
  db.exec("UPDATE pending_totp SET expires_at=0");
  assert.equal(
    (await post("2fa/confirm", { code: code() }, cookie)).statusCode,
    409,
  );
  assert.deepEqual(active(), before);
});

test("public expiry is mandatory and capped on share and reverse request creation", async () => {
  for (const expiresInHours of [null, 49]) {
    const body = {
      files: [{ name: "a.txt", size: 1 }],
      options: { expiresInHours },
    };
    assert.equal(
      (
        await app.inject({
          method: "POST",
          url: "/api/v1/uploads",
          headers,
          payload: body,
        })
      ).statusCode,
      400,
    );
    assert.equal(
      (
        await app.inject({
          method: "POST",
          url: "/api/v1/me/upload-requests",
          headers,
          payload: { title: "request", expiresInHours, maxTotalSize: 10 },
        })
      ).statusCode,
      400,
    );
  }
});

test("password rotation invalidates all prior grants; restricted previews never serve content", async () => {
  const uploads = "/api/v1/uploads";
  const created = await app.inject({
    method: "POST",
    url: uploads,
    headers,
    payload: {
      files: [{ name: "test.txt", size: 1, type: "text/plain" }],
      options: { password: credentials.password },
    },
  });
  assert.equal(created.statusCode, 201);
  const upload = created.json();
  const file = upload.files[0].id;
  const chunk = await app.inject({
    method: "PATCH",
    url: `${uploads}/${upload.id}/files/${file}`,
    headers: {
      cookie,
      "content-type": "application/offset+octet-stream",
      "upload-offset": "0",
      "content-length": "1",
    },
    payload: Buffer.from("x"),
  });
  assert.equal(chunk.statusCode, 204);
  const completed = await app.inject({
    method: "POST",
    url: `${uploads}/${upload.id}/complete`,
    headers,
    payload: {},
  });
  assert.equal(completed.statusCode, 200);
  const base = `/api/v1/shares/${completed.json().token}`;
  const managed = (
    await app.inject({ url: "/api/v1/me/shares", headers })
  ).json().shares[0];
  assert.ok(managed.expiresAt);
  const unlock = async (password: string) => {
    const result = await app.inject({
      method: "POST",
      url: base + "/unlock",
      payload: { password },
    });
    assert.equal(result.statusCode, 200);
    return { "x-veyra-grant": result.json().grant };
  };
  const change = (fields: object) =>
    app.inject({
      method: "PATCH",
      url: `/api/v1/me/shares/${managed.id}`,
      headers,
      payload: {
        title: null,
        description: null,
        recipientEmail: null,
        expiresInHours: 24,
        maxDownloads: null,
        ...fields,
      },
    });
  const old = await unlock(credentials.password);
  const published = (await app.inject({ url: base, headers: old })).json()
    .files[0];
  const direct = published.directUrl;
  const preview = published.previewUrl;
  assert.ok(direct && preview);
  assert.equal(
    (await app.inject({ url: preview, headers: old })).statusCode,
    200,
  );
  assert.equal((await change({ expiresInHours: null })).statusCode, 400);
  assert.equal(
    (await change({ password: "changed share password" })).statusCode,
    200,
  );
  for (const url of [direct, preview, base + "/download-all"])
    assert.equal((await app.inject({ url, headers: old })).statusCode, 401);
  const fresh = await unlock("changed share password");
  assert.equal(
    (await app.inject({ url: preview, headers: fresh })).statusCode,
    200,
  );
  assert.equal((await change({ maxDownloads: 1 })).statusCode, 200);
  const meta = (await app.inject({ url: base, headers: fresh })).json();
  assert.equal(meta.files[0].previewUrl, null);
  assert.equal(meta.files[0].previewable, false);
  assert.equal(
    (
      await app.inject({
        url: preview,
        headers: { ...fresh, range: "bytes=0-0" },
      })
    ).statusCode,
    403,
  );
  assert.equal(
    (await app.inject({ url: direct, headers: fresh })).statusCode,
    200,
  );
  assert.equal(
    (await app.inject({ url: base + "/download-all", headers: fresh }))
      .statusCode,
    410,
  );
});

test("one alert per recognized browser, single-use login, passkey origin and session checks", async () => {
  const settings = await app.inject({
    url: "/api/v1/admin/email",
    method: "PUT",
    headers,
    payload: {
      host: "smtp.example.test",
      port: 587,
      secure: false,
      user: "",
      password: "",
      fromName: "Veyra",
      fromAddress: "alerts@example.test",
    },
  });
  assert.equal(settings.statusCode, 200);
  const login = async (browser = "") => {
    const { challenge } = (await post("login", credentials)).json();
    const payload = { challenge, code: code() };
    const res = await post("login/verify", payload, browser);
    assert.equal(res.statusCode, 200);
    assert.equal(
      (await post("login/verify", payload, browser)).statusCode,
      401,
    );
    return cookies(res.headers["set-cookie"]);
  };
  const other = await login();
  assert.match(other, /veyra_browser=/);
  await login(other);
  assert.deepEqual(alerts, [credentials.email]);
  const badOrigin = await app.inject({
    url: auth + "passkeys/login/options",
    method: "POST",
    headers: { origin: "https://other.example.test" },
  });
  assert.equal(badOrigin.statusCode, 403);
  assert.equal(
    (await post("passkeys/register/options", credentials, cookie)).statusCode,
    401,
  );
  const opts = await post(
    "passkeys/register/options",
    { ...credentials, code: code() },
    cookie,
  );
  assert.equal(opts.statusCode, 200);
  assert.equal(opts.json().authenticatorSelection.userVerification, "required");
  assert.equal(opts.json().rp.id, "share.example.test");
  const wrongSession = `${other}; ${cookies(opts.headers["set-cookie"])}`;
  assert.equal(
    (
      await post(
        "passkeys/register/verify",
        { response: { id: "invalid" } },
        wrongSession,
      )
    ).statusCode,
    401,
  );
  const next = await post(
    "2fa/setup",
    { ...credentials, code: code() },
    cookie,
  );
  assert.equal(next.statusCode, 200);
  assert.equal(
    (await post("2fa/confirm", { code: totpCode(next.json().secret) }, other))
      .statusCode,
    409,
  );
  assert.equal(
    (await post("2fa/confirm", { code: totpCode(next.json().secret) }, cookie))
      .statusCode,
    200,
  );
  assert.equal(
    (
      await app.inject({
        url: "/api/v1/auth/status",
        headers: { cookie: other },
      })
    ).json().authenticated,
    false,
  );
  assert.equal(
    db.prepare("SELECT COUNT(*) AS count FROM pending_totp").get()?.count,
    0,
  );
});
