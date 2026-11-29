import { describe, expect, it } from "vitest";
import { createRedactor, detectors, findInvisible, hasInvisible, hasSecrets, isSensitiveKey, protect, redact, removeInvisible, scan } from "../src/index";
import { aadhaar, fake, gstin } from "./fixtures";

const idsIn = (text: string, options?: Parameters<typeof scan>[1]) => scan(text, options).map((f) => f.id);

describe("secrets, detected by value", () => {
  const cases: Array<[string, string, string]> = [
    ["aws-access-key", `aws key ${fake.awsAccessKey} in config`, fake.awsAccessKey],
    ["aws-secret-key", `aws_secret_access_key = ${fake.awsSecret}`, fake.awsSecret],
    ["github-token", `token ${fake.github} pushed`, fake.github],
    ["github-token", `pat ${fake.githubPat}`, fake.githubPat],
    ["gitlab-token", `use ${fake.gitlab}`, fake.gitlab],
    ["slack-token", `slack ${fake.slack}`, fake.slack],
    ["slack-webhook", `post to ${fake.slackWebhook}`, fake.slackWebhook],
    ["discord-webhook", `post to ${fake.discordWebhook}`, fake.discordWebhook],
    ["stripe-key", `charge with ${fake.stripeLive}`, fake.stripeLive],
    ["stripe-key", `verify ${fake.stripeWebhook}`, fake.stripeWebhook],
    ["anthropic-key", `claude ${fake.anthropic}`, fake.anthropic],
    ["openai-key", `openai ${fake.openai}`, fake.openai],
    ["google-api-key", `maps ${fake.google}`, fake.google],
    ["huggingface-token", `hf ${fake.huggingface}`, fake.huggingface],
    ["npm-token", `publish ${fake.npm}`, fake.npm],
    ["sendgrid-key", `mail ${fake.sendgrid}`, fake.sendgrid],
    ["twilio-key", `sms ${fake.twilio}`, fake.twilio],
    ["shopify-token", `shop ${fake.shopify}`, fake.shopify],
    ["telegram-token", `bot ${fake.telegram}`, fake.telegram],
    ["mailgun-key", `mailgun ${fake.mailgun}`, fake.mailgun],
    ["razorpay-key", `pay ${fake.razorpay}`, fake.razorpay],
    ["jwt", `session ${fake.jwt} ok`, fake.jwt],
    ["private-key", `key:\n${fake.privateKey}\n`, fake.privateKey],
  ];
  for (const [id, text, value] of cases) {
    it(`finds ${id}`, () => {
      const found = scan(text);
      expect(found.map((f) => f.id)).toEqual([id]);
      expect(found[0]!.value).toBe(value);
      expect(redact(text)).not.toContain(value);
    });
  }

  it("finds the Azure storage key inside a connection string, leaving the rest", () => {
    const text = `DefaultEndpointsProtocol=https;AccountName=acme;${fake.azure};EndpointSuffix=core.windows.net`;
    expect(redact(text)).toBe("DefaultEndpointsProtocol=https;AccountName=acme;AccountKey=[AZURE_STORAGE_KEY];EndpointSuffix=core.windows.net");
  });

  it("masks only the password in a URL", () => {
    expect(redact("postgres://admin:s3cr3t-Pass@db.internal:5432/app")).toBe("postgres://admin:[PASSWORD]@db.internal:5432/app");
    expect(redact("https://user:${DB_PASSWORD}@host/")).toBe("https://user:${DB_PASSWORD}@host/");
  });

  it("masks Bearer and Basic credentials but not the words", () => {
    expect(redact("curl -H 'Authorization: Bearer abcDEF123456ghiJKL789'")).toBe("curl -H 'Authorization: Bearer [TOKEN]'");
    expect(redact(`Authorization: Basic ${btoa("admin:hunter2")}`)).toBe("Authorization: Basic [TOKEN]".replace("TOKEN", "BASIC_AUTH"));
    expect(redact("Bearer authentication is described in RFC 6750")).toBe("Bearer authentication is described in RFC 6750");
    expect(redact("Basic authentication sends credentials")).toBe("Basic authentication sends credentials");
  });

  it("treats test keys as medium confidence, still masked by default", () => {
    expect(scan(fake.stripeTest)[0]!.confidence).toBe("medium");
    expect(scan(fake.stripeTest, { minConfidence: "high" })).toEqual([]);
  });
});

describe("secrets, detected by key name", () => {
  it("handles JSON, escaped JSON, env files, YAML, query strings and headers", () => {
    expect(redact('{"password":"hunter2","user":"ravi"}')).toBe('{"password":"[SECRET]","user":"ravi"}');
    expect(redact('{\\"client_secret\\":\\"abc\\"}')).toBe('{\\"client_secret\\":\\"[SECRET]\\"}');
    expect(redact("DB_PASSWORD=hunter2\nPORT=3000")).toBe("DB_PASSWORD=[SECRET]\nPORT=3000");
    expect(redact("api_key: abc123\nname: shop")).toBe("api_key: [SECRET]\nname: shop");
    expect(redact("/callback?code=1&access_token=abc.def&state=x")).toBe("/callback?code=1&access_token=[SECRET]&state=x");
    expect(redact("X-Api-Key: 9f8e7d6c")).toBe("X-Api-Key: [SECRET]");
    expect(redact("Cookie: session=abc; theme=dark")).toBe("Cookie: [SECRET]; theme=dark");
    expect(redact("password => 'swordfish'")).toBe("password => '[SECRET]'");
  });

  it("leaves harmless keys alone", () => {
    const text = '{"max_tokens":1000,"total_tokens":52,"token_type":"bearer","author":"CK","passwordResetUrl":"/reset","expires_in":3600}';
    expect(redact(text)).toBe(text);
    expect(redact("if (password == null) return")).toBe("if (password == null) return");
  });

  it("doesn't re-mask placeholders or its own output", () => {
    for (const text of ['"password": "****"', "password=${PASSWORD}", 'token: "<your token>"', "secret=[SECRET]", 'api_key: "[REDACTED]"']) {
      expect(redact(text)).toBe(text);
    }
    const once = redact(`key=${fake.stripeLive} mail a@b.co`);
    expect(redact(once)).toBe(once);
  });

  it("knows which keys are sensitive", () => {
    for (const k of ["password", "apiKey", "API_KEY", "client_secret", "Authorization", "x-api-key", "refreshToken", "set-cookie", "DATABASE_URL", "pin"]) {
      expect(isSensitiveKey(k), k).toBe(true);
    }
    for (const k of ["author", "max_tokens", "passwordPolicy", "hasPassword", "tokenizer", "spin", "compass", "secretName"]) {
      expect(isSensitiveKey(k), k).toBe(false);
    }
  });
});

describe("personal data", () => {
  it("finds emails, cards, IBANs, phone numbers and IPs", () => {
    expect(redact("mail ravi.k+test@acme.co.in now")).toBe("mail [EMAIL] now");
    expect(redact("card 4242 4242 4242 4242 exp")).toBe("card [CARD] exp");
    expect(redact("card 4111-1111-1111-1111")).toBe("card [CARD]");
    expect(redact("iban GB82 WEST 1234 5698 7654 32")).toBe("iban [IBAN]");
    expect(redact("call +1 (415) 555-0132 or +44 20 7946 0958")).toBe("call [PHONE] or [PHONE]");
    expect(redact("from 203.0.113.9")).toBe("from [IP_ADDRESS]");
  });

  it("doesn't flag numbers that fail the checksum or look like other things", () => {
    expect(redact("order 4242 4242 4242 4241")).toBe("order 4242 4242 4242 4241");
    expect(redact("timestamp 1732872000000 id 1111111111111111")).toBe("timestamp 1732872000000 id 1111111111111111");
    expect(redact("version 1.2.3 and build 10.0.19045")).toBe("version 1.2.3 and build 10.0.19045");
    expect(redact("listening on 127.0.0.1:3000")).toBe("listening on 127.0.0.1:3000");
    expect(scan("listening on 127.0.0.1", { minConfidence: "low" })[0]?.id).toBe("ip-address");
  });
});

describe("India pack", () => {
  const a = aadhaar();
  it("finds Aadhaar with a valid Verhoeff checksum", () => {
    expect(redact(`aadhaar ${a.slice(0, 4)} ${a.slice(4, 8)} ${a.slice(8)}`)).toBe("aadhaar [AADHAAR]");
    expect(scan(a)[0]).toMatchObject({ id: "aadhaar", confidence: "medium" });
    const wrong = a.slice(0, 11) + ((Number(a[11]) + 1) % 10);
    expect(idsIn(wrong)).toEqual([]);
  });

  it("finds PAN, GSTIN (with its checksum) and UPI IDs", () => {
    const g = gstin();
    expect(redact("PAN ABCPE1234F")).toBe("PAN [PAN]");
    expect(redact(`GSTIN ${g}`)).toBe("GSTIN [GSTIN]");
    expect(idsIn(g.slice(0, 14) + (g[14] === "A" ? "B" : "A"))).not.toContain("gstin");
    expect(redact("pay ravi.kumar@okaxis or 98765@ybl.")).toBe("pay [UPI_ID] or [UPI_ID].");
    expect(redact("mail ravi@okaxis.com")).toBe("mail [EMAIL]");
  });

  it("finds Indian phone numbers with a prefix; bare 10 digits only at low confidence", () => {
    expect(redact("call +91 98765 43210 or 098765-43210")).toBe("call [PHONE] or [PHONE]");
    expect(redact("ref 9876543210")).toBe("ref 9876543210");
    expect(redact("ref 9876543210", { minConfidence: "low" })).toBe("ref [PHONE]");
  });

  it("can be switched off as a group", () => {
    expect(redact("PAN ABCPE1234F", { skip: ["india"] })).toBe("PAN ABCPE1234F");
  });
});

describe("objects", () => {
  it("redacts deeply, masks sensitive keys whatever the value, and never mutates the input", () => {
    const input = {
      user: { name: "Ravi", email: "ravi@acme.in", password: "hunter2", pin: 1234 },
      headers: { authorization: "Bearer abc123def456ghi", "content-type": "application/json" },
      items: [{ note: `paid with ${fake.stripeLive}` }],
      usage: { total_tokens: 1200 },
    };
    const before = JSON.stringify(input);
    expect(redact(input)).toEqual({
      user: { name: "Ravi", email: "[EMAIL]", password: "[SECRET]", pin: "[SECRET]" },
      headers: { authorization: "[SECRET]", "content-type": "application/json" },
      items: [{ note: "paid with [STRIPE_KEY]" }],
      usage: { total_tokens: 1200 },
    });
    expect(JSON.stringify(input)).toBe(before);
  });

  it("handles errors, maps, sets, dates, URLs, cycles and big numbers", () => {
    const err = new Error(`login failed for ravi@acme.in`, { cause: { token: "abc" } });
    const out = redact(err);
    expect(out).toBeInstanceOf(Error);
    expect(out.message).toBe("login failed for [EMAIL]");
    expect(out.stack).not.toContain("ravi@acme.in");
    expect(out.cause).toEqual({ token: "[SECRET]" });

    expect(redact(new Map([["password", "x1"], ["mail", "a@b.co"]]))).toEqual(new Map([["password", "[SECRET]"], ["mail", "[EMAIL]"]]));
    expect(redact(new Set(["a@b.co"]))).toEqual(new Set(["[EMAIL]"]));
    const d = new Date(0);
    expect(redact({ d }).d).toEqual(d);
    expect(redact(new URL("https://admin:pw123@x.dev/"))).toBe("https://admin:[PASSWORD]@x.dev/");

    const cyclic: Record<string, unknown> = { email: "a@b.co" };
    cyclic.self = cyclic;
    const r = redact(cyclic) as Record<string, unknown>;
    expect(r.email).toBe("[EMAIL]");
    expect(r.self).toBe(r);

    expect(redact({ card: 4242424242424242 })).toEqual({ card: "[CARD]" });
    expect(redact({ count: 42, ok: true, none: null })).toEqual({ count: 42, ok: true, none: null });
  });

  it("can skip key-based masking", () => {
    expect(redact({ password: "hunter2" }, { keys: false })).toEqual({ password: "hunter2" });
  });
});

describe("options", () => {
  const text = `key ${fake.stripeLive} mail ravi@acme.in card 4242 4242 4242 4242`;

  it("mask styles", () => {
    expect(redact(text, { mask: "stars" })).toBe("key **** mail **** card ****");
    expect(redact(text, { mask: "partial" })).toBe(`key ${fake.stripeLive.slice(0, 4)}****${fake.stripeLive.slice(-4)} mail r***@acme.in card ****4242`);
    const hashed = redact(text, { mask: "hash" });
    expect(hashed).toMatch(/^key \[STRIPE_KEY:[0-9a-f]{8}\] mail \[EMAIL:[0-9a-f]{8}\] card \[CARD:[0-9a-f]{8}\]$/);
    expect(redact("ravi@acme.in", { mask: "hash" })).toBe(redact("ravi@acme.in", { mask: "hash" }));
    expect(redact("ravi@acme.in", { mask: "hash", hashSalt: "a" })).not.toBe(redact("ravi@acme.in", { mask: "hash", hashSalt: "b" }));
    expect(redact(text, { mask: (f) => `<${f.id}>` })).toBe("key <stripe-key> mail <email> card <credit-card>");
  });

  it("only, skip and allow", () => {
    expect(redact(text, { only: ["email"] })).toBe(`key ${fake.stripeLive} mail [EMAIL] card 4242 4242 4242 4242`);
    expect(redact(text, { only: ["pii"] })).toBe(`key ${fake.stripeLive} mail [EMAIL] card [CARD]`);
    expect(redact(text, { skip: ["secret"] })).toBe(`key ${fake.stripeLive} mail [EMAIL] card [CARD]`);
    expect(redact(text, { allow: ["ravi@acme.in", /^4242/] })).toBe("key [STRIPE_KEY] mail ravi@acme.in card 4242 4242 4242 4242");
  });

  it("custom detectors", () => {
    const options = { detectors: [{ id: "employee-id", label: "EMPLOYEE_ID", group: "custom", pattern: /\bEMP-\d{6}\b/ }] };
    expect(redact("by EMP-004211 today", options)).toBe("by [EMPLOYEE_ID] today");
    expect(redact("ticket #T-55", { detectors: [{ id: "t", label: "TICKET", group: "custom", pattern: /#(T-\d+)/, valueGroup: 1 }] })).toBe("ticket #[TICKET]");
  });

  it("createRedactor reuses compiled options", () => {
    const r = createRedactor({ mask: "stars", skip: ["ip-address"] });
    expect(r.redact("a@b.co from 8.8.8.8")).toBe("**** from 8.8.8.8");
    expect(r.scan("a@b.co")).toHaveLength(1);
    expect(r.hasSecrets({ x: "a@b.co" })).toBe(true);
  });
});

describe("protect and restore (for LLM prompts)", () => {
  it("swaps values for stable placeholders and restores them", () => {
    const p = protect(`Refund ravi@acme.in (card 4242 4242 4242 4242). CC ravi@acme.in and priya@acme.in.`);
    expect(p.text).toBe("Refund [EMAIL_1] (card [CARD_1]). CC [EMAIL_1] and [EMAIL_2].");
    expect(p.count).toBe(3);
    expect(p.restore("Done: emailed [EMAIL_1] and [EMAIL_2]; card [CARD_1] refunded.")).toBe(
      "Done: emailed ravi@acme.in and priya@acme.in; card 4242 4242 4242 4242 refunded.",
    );
  });

  it("is a no-op on clean or odd input", () => {
    expect(protect("nothing here").text).toBe("nothing here");
    expect(protect(undefined as unknown as string).text).toBe("");
  });
});

describe("invisible characters", () => {
  it("keeps the 0.0.1 API", () => {
    expect(hasInvisible("admin\u200B")).toBe(true);
    expect(hasInvisible("plain text")).toBe(false);
    expect(findInvisible("if (isAdmin\u202E) {")).toEqual([{ index: 11, kind: "bidi", codePoint: "U+202E" }]);
    expect(findInvisible("hi\u{E0069}")).toEqual([{ index: 2, kind: "tag", codePoint: "U+E0069" }]);
  });

  it("doesn't flag emoji, flags, Indic or Persian joiners, or a leading BOM", () => {
    for (const ok of ["👨\u200D👩\u200D👧", "🏴\u{e0067}\u{e0062}\u{e0065}\u{e006e}\u{e0067}\u{e007f}", "क्\u200Dष", "می\u200Cخواهم", "\uFEFFhello"]) {
      expect(findInvisible(ok), ok).toEqual([]);
    }
  });

  it("removes them, and redact strips them so they can't split a secret", () => {
    expect(removeInvisible("pass\u200Bword 👨\u200D👩\u200D👧")).toBe("password 👨\u200D👩\u200D👧");
    const split = fake.stripeLive.slice(0, 10) + "\u200B" + fake.stripeLive.slice(10);
    expect(redact(`key ${split}`)).toBe("key [STRIPE_KEY]");
    expect(redact(`key ${split}`, { stripInvisible: false })).not.toBe("key [STRIPE_KEY]");
  });
});

describe("robustness", () => {
  it("never throws and passes non-text through", () => {
    for (const v of [undefined, null, 0, NaN, true, Symbol("s"), () => 1, "", 10n]) {
      expect(() => redact(v)).not.toThrow();
    }
    expect(redact("")).toBe("");
    expect(scan(42 as unknown as string)).toEqual([]);
    expect(hasSecrets(null)).toBe(false);
  });

  it("stays fast on adversarial input (no catastrophic backtracking)", () => {
    const inputs = [
      "a".repeat(200_000),
      "a@".repeat(50_000),
      "1 ".repeat(100_000),
      "password=".repeat(20_000),
      "-----BEGIN PRIVATE KEY-----".repeat(5_000),
      `${"x.".repeat(50_000)}@`,
      "+1 ".repeat(50_000),
      "eyJ".repeat(50_000),
    ];
    for (const input of inputs) {
      const t = performance.now();
      redact(input);
      expect(performance.now() - t, input.slice(0, 20)).toBeLessThan(1500);
    }
  });

  it("exports every built-in detector with a unique id", () => {
    const ids = detectors.map((d) => d.id);
    expect(new Set(ids).size).toBe(ids.length);
    expect(ids.length).toBeGreaterThanOrEqual(30);
  });
});
