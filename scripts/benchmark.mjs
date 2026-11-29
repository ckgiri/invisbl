// Runs invisbl over realistic log lines: what gets caught, what gets wrongly masked, and speed.
// Run: npm run bench
import { createRedactor } from "../dist/index.js";

const j = (...p) => p.join("");
const secrets = {
  stripe: j("sk_", "live_", "51HxQ2eKz8ABCdefGHij0123456789"),
  aws: j("AKIA", "IOSFODNN7", "EXAMPLE"),
  github: j("ghp_", "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"),
  openai: j("sk-", "proj-", "Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8Qr9St0Uv1Wx2Yz3"),
  jwt: j("eyJhbGciOiJIUzI1NiJ9", ".", "eyJzdWIiOiIxMjM0NTY3ODkwIn0", ".", "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"),
  bearer: "abcDEF123456ghiJKL789",
};

// [line, values that must disappear]
const sensitive = [
  [`{"user":"ravi","password":"hunter2"}`, ["hunter2"]],
  [`{"api_key":"${secrets.stripe}"}`, [secrets.stripe]],
  [`Authorization: Bearer ${secrets.bearer}`, [secrets.bearer]],
  [`Stripe error: invalid key ${secrets.stripe} for account`, [secrets.stripe]],
  [`Loaded AWS credentials ${secrets.aws} from env`, [secrets.aws]],
  [`git push failed with token ${secrets.github}`, [secrets.github]],
  [`OpenAI request with ${secrets.openai} timed out`, [secrets.openai]],
  [`session cookie ${secrets.jwt} expired`, [secrets.jwt]],
  [`DATABASE_URL=postgres://admin:s3cr3tPass@db:5432/app`, ["s3cr3tPass"]],
  [`connect postgres://admin:s3cr3tPass@db:5432/app failed`, ["s3cr3tPass"]],
  [`password reset sent to ravi.kumar@acme.in`, ["ravi.kumar@acme.in"]],
  [`payment declined card 4242 4242 4242 4242`, ["4242 4242 4242 4242"]],
  [`KYC: PAN ABCPE1234F verified`, ["ABCPE1234F"]],
  [`refund to ravi@okaxis initiated`, ["ravi@okaxis"]],
  [`call customer at +91 98765 43210`, ["+91 98765 43210"]],
  [`curl -H "X-Api-Key: 9f8e7d6c5b4a" https://api.example.com`, ["9f8e7d6c5b4a"]],
  [`client_secret=abc123xyz&grant_type=client_credentials`, ["abc123xyz"]],
];

const clean = [
  `GET /api/orders/12345 200 34ms`,
  `{"max_tokens":1000,"total_tokens":52,"token_type":"bearer"}`,
  `User clicked "Reset password" button`,
  `Bearer authentication is described in RFC 6750`,
  `Build 10.0.19045 finished in 4.2s`,
  `{"author":"CK","passwordPolicy":"min 12 chars"}`,
  `order 4242 4242 4242 4241 shipped`,
  `listening on 127.0.0.1:3000`,
  `if (password == null) throw new Error("missing")`,
  `token count: 1532, cost $0.004`,
];

const { redact } = createRedactor();

let caught = 0;
let total = 0;
const missed = [];
for (const [line, values] of sensitive) {
  const out = redact(line);
  for (const v of values) {
    total++;
    if (out.includes(v)) missed.push(line);
    else caught++;
  }
}
const wrong = clean.filter((line) => redact(line) !== line);

const speed = (corpus) => {
  const iterations = 100000;
  for (let i = 0; i < 20000; i++) redact(corpus[i % corpus.length]); // warm up the JIT
  const start = performance.now();
  for (let i = 0; i < iterations; i++) redact(corpus[i % corpus.length]);
  return Math.round(iterations / ((performance.now() - start) / 1000)).toLocaleString("en-US");
};

console.table([
  {
    caught: `${caught}/${total}`,
    "false alarms": `${wrong.length}/${clean.length}`,
    "clean lines/sec": speed(clean),
    "lines with secrets/sec": speed(sensitive.map(([l]) => l)),
  },
]);
if (process.argv.includes("--verbose")) {
  console.log("missed:", missed);
  console.log("wrongly changed:", wrong.map((l) => `${l}  →  ${redact(l)}`));
}
