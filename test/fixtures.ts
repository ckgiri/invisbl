// Fake credentials, assembled at runtime so secret scanners (GitHub push protection) don't flag this repository.
import { gstinChecksum, verhoeff } from "../src/validators";

const j = (...parts: string[]) => parts.join("");

export const fake = {
  awsAccessKey: j("AKIA", "IOSFODNN7", "EXAMPLE"),
  awsSecret: j("wJalrXUtnFEMI/K7MDENG/", "bPxRfiCYEXAMPLEKEY"),
  github: j("ghp_", "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"),
  githubPat: j("github_pat_", "11ABCDEFG0123456789_abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJ"),
  gitlab: j("glpat-", "xY7zA9bC1dE3fG5hJ7kL"),
  slack: j("xoxb-", "1234567890-1234567890123-AbCdEfGhIjKlMnOpQrStUvWx"),
  slackWebhook: j("https://hooks.slack.com/services/", "T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX"),
  discordWebhook: j("https://discord.com/api/webhooks/", "123456789012345678/AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"),
  stripeLive: j("sk_", "live_", "51HxQ2eKz8ABCdefGHij0123456789"),
  stripeTest: j("sk_", "test_", "51HxQ2eKz8ABCdefGHij0123456789"),
  stripeWebhook: j("whsec_", "AbCdEfGhIjKlMnOpQrStUvWxYz012345"),
  anthropic: j("sk-ant-", "api03-", "Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8Qr9St0Uv1Wx2Yz3"),
  openai: j("sk-", "proj-", "Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8Qr9St0Uv1Wx2Yz3"),
  google: j("AIza", "SyA1bC2dE3fG4hI5jK6lM7nO8pQ9rS0tU1v"),
  huggingface: j("hf_", "Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8Qr9St0Uv1W"),
  npm: j("npm_", "Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8Qr9St0Uv1Wx2"),
  sendgrid: j("SG.", "Ab1Cd2Ef3Gh4Ij5Kl6Mn7O", ".", "Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8Qr9St0Uv1Wx2Yz3Ab1C"),
  twilio: j("SK", "0123456789abcdef0123456789abcdef"),
  shopify: j("shpat_", "0123456789abcdef0123456789abcdef"),
  telegram: j("123456789", ":AA", "Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8Qr9St0Uv1"),
  mailgun: j("key-", "0123456789abcdef0123456789abcdef"),
  razorpay: j("rzp_", "live_", "Ab1Cd2Ef3Gh4Ij"),
  azure: j("AccountKey=", "A".repeat(43), "b".repeat(43), "=="),
  jwt: j("eyJhbGciOiJIUzI1NiJ9", ".", "eyJzdWIiOiIxMjM0NTY3ODkwIn0", ".", "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"),
  privateKey: j("-----BEGIN ", "RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA7\nabc\n-----END ", "RSA PRIVATE KEY-----"),
};

/** A valid Aadhaar-format number: 11 digits plus the Verhoeff check digit. */
export function aadhaar(first11 = "23456789012"): string {
  for (let d = 0; d <= 9; d++) if (verhoeff(first11 + d)) return first11 + d;
  throw new Error("no check digit");
}

/** A valid GSTIN: state code, PAN, entity number, Z, and the check character. */
export function gstin(first14 = "27ABCPE1234F1Z"): string {
  for (const ch of "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ") if (gstinChecksum(first14 + ch)) return first14 + ch;
  throw new Error("no check character");
}
