import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
  type AuthenticationResponseJSON,
  type RegistrationResponseJSON,
} from "@simplewebauthn/server";
import { z } from "zod";
import { config } from "./config.js";
import type { UserRecord, VeyraDatabase } from "./database.js";
import { createPublicToken, anonymizeIp } from "./security.js";

const proof = z.object({
  password: z.string().min(1).max(256),
  code: z.string().min(6).max(32).optional(),
});
const assertion = z.object({
  response: z.object({ id: z.string().min(1).max(2048) }).passthrough(),
});
const authLimit = {
  config: { rateLimit: { max: 10, timeWindow: "10 minutes" } },
};

// Ceremonies are bound to a browser and (for registration) a live session.
// They expire on restart and are consumed before asynchronous verification.
export function registerPasskeys(
  app: FastifyInstance,
  db: VeyraDatabase,
  current: (req: FastifyRequest) => UserRecord | undefined,
  session: (req: FastifyRequest) => string,
  reauth: (
    user: UserRecord,
    password: string,
    code?: string,
  ) => Promise<boolean>,
  login: (user: UserRecord, reply: FastifyReply) => Promise<unknown>,
) {
  const { origin, hostname: rpID, protocol } = new URL(config.VEYRA_BASE_URL);
  const root = "/api/v1/auth/passkeys";
  const pending = new Map<
    string,
    { challenge: string; session?: string; until: number }
  >();
  const audit = (req: FastifyRequest, userId: string, action: string) =>
    db.audit(
      null,
      `auth.passkey_${action}`,
      anonymizeIp(req.ip, config.ipSalt),
      { userId },
    );
  function remember(reply: FastifyReply, challenge: string, binding?: string) {
    for (const [id, item] of pending)
      if (item.until <= Date.now()) pending.delete(id);
    if (pending.size >= 4096)
      throw Object.assign(Error("Please try later."), { statusCode: 429 });
    const id = createPublicToken();
    pending.set(id, {
      challenge,
      session: binding,
      until: Date.now() + 180_000,
    });
    reply.header(
      "Set-Cookie",
      `veyra_ceremony=${id}; HttpOnly; SameSite=Strict; Path=${root}; Max-Age=180${config.VEYRA_SECURE_COOKIES ? "; Secure" : ""}`,
    );
  }
  function take(req: FastifyRequest, binding?: string) {
    const id = req.headers.cookie?.match(
      /(?:^|;\s*)veyra_ceremony=([A-Za-z0-9_-]+)(?:;|$)/,
    )?.[1];
    if (!id) return;
    const item = pending.get(id);
    pending.delete(id);
    if (item && item.session === binding && item.until > Date.now())
      return item.challenge;
  }
  const reject = (reply: FastifyReply) =>
    reply
      .code(401)
      .send({ message: "Passkey verification failed. Please try again." });
  const guard = async (req: FastifyRequest, reply: FastifyReply) => {
    reply.header("Cache-Control", "no-store");
    if (
      (protocol !== "https:" && rpID !== "localhost") ||
      (req.method !== "GET" && req.headers.origin !== origin)
    ) {
      return reply
        .code(403)
        .send({
          message: "Passkeys require the configured HTTPS origin or localhost.",
        });
    }
  };
  const options = { ...authLimit, preHandler: guard };
  app.get(root, { preHandler: guard }, async (req, reply) => {
    const user = current(req);
    if (!user) return reject(reply);
    return db.listPasskeys(user.id);
  });
  app.post(`${root}/register/options`, options, async (req, reply) => {
    const user = current(req);
    const { password, code } = proof.parse(req.body);
    if (!user || !(await reauth(user, password, code))) return reject(reply);
    const result = await generateRegistrationOptions({
      rpID,
      rpName: "Veyra",
      userName: user.email,
      userID: new TextEncoder().encode(user.id),
      attestationType: "none",
      authenticatorSelection: {
        residentKey: "required",
        userVerification: "required",
      },
      excludeCredentials: db.listPasskeys(user.id).map(({ id }) => ({ id })),
    });
    if (!current(req)) return reject(reply);
    remember(reply, result.challenge, session(req));
    return result;
  });
  app.post(`${root}/register/verify`, options, async (req, reply) => {
    const user = current(req);
    const expectedChallenge = take(req, session(req));
    if (!user || !expectedChallenge) return reject(reply);
    const { response } = assertion.parse(req.body);
    const result = await verifyRegistrationResponse({
      response: response as unknown as RegistrationResponseJSON,
      expectedOrigin: origin,
      expectedRPID: rpID,
      expectedChallenge,
      requireUserVerification: true,
    }).catch(() => null);
    if (!result?.verified || !current(req)) return reject(reply);
    const { id, publicKey, counter } = result.registrationInfo.credential;
    if (
      !db.savePasskey({
        id,
        user_id: user.id,
        public_key: publicKey,
        counter,
        created_at: Date.now(),
      })
    ) {
      return reply
        .code(409)
        .send({
          message: "Passkey already registered or account limit reached.",
        });
    }
    audit(req, user.id, "added");
    return { added: true };
  });
  app.post(`${root}/remove`, options, async (req, reply) => {
    const user = current(req);
    const { id, password, code } = proof
      .extend({ id: z.string().max(2048) })
      .parse(req.body);
    if (
      !user ||
      !(await reauth(user, password, code)) ||
      !current(req) ||
      !db.removePasskey(user.id, id, session(req))
    )
      return reject(reply);
    audit(req, user.id, "removed");
    return { removed: true };
  });
  app.post(`${root}/login/options`, options, async (_req, reply) => {
    const result = await generateAuthenticationOptions({
      rpID,
      userVerification: "required",
    });
    remember(reply, result.challenge);
    return result;
  });
  app.post(`${root}/login/verify`, options, async (req, reply) => {
    const expectedChallenge = take(req);
    const { response } = assertion.parse(req.body);
    const key = db.findPasskey(response.id);
    if (!key || !expectedChallenge) return reject(reply);
    const auth = response as unknown as AuthenticationResponseJSON;
    if (
      auth.response?.userHandle !==
      Buffer.from(key.user_id).toString("base64url")
    )
      return reject(reply);
    const result = await verifyAuthenticationResponse({
      response: auth,
      expectedOrigin: origin,
      expectedRPID: rpID,
      expectedChallenge,
      requireUserVerification: true,
      credential: {
        id: key.id,
        counter: key.counter,
        publicKey: new Uint8Array(key.public_key),
      },
    }).catch(() => null);
    const user = db.findUserById(key.user_id);
    if (
      !result?.verified ||
      !user?.email_verified_at ||
      user.disabled_at !== null ||
      !db.advancePasskey(key, result.authenticationInfo.newCounter)
    )
      return reject(reply);
    audit(req, user.id, "verified");
    return login(user, reply);
  });
}
