/** Personal data in a response — found WITHOUT the operator naming it first.
 *
 *  Three formats with their own mathematical check, so a hit is not just a
 *  regex coincidence:
 *    iban                 ISO 13616: country code, length for that country
 *                         (when known) and mod-97 check digits
 *    payment_card         13-19 digits, a known card-network prefix and Luhn
 *    tr_identity_number   11 digits, first digit not 0, both TC Kimlik checks
 *
 *  Formats without a check (e-mail, phone, names) are NOT matched on purpose:
 *  ordinary pages show contact details all the time. Published test values
 *  (4111 1111 1111 1111, DE89 3704 0044 0532 0130 00 ...) are ignored, and so
 *  is any value that already appears in what we sent (an echo). Values are
 *  masked in the result — the full value stays only in the caller's transcript.
 */

export type PersonalDataKind = "iban" | "payment_card" | "tr_identity_number";

export interface PersonalDataHit {
  kind: PersonalDataKind;
  /** masked value, e.g. "GB…3000 (22 chars)" */
  masked: string;
  /** country code / card network — safe to show */
  detail?: string;
}

/** Lengths of national IBANs (ISO 13616 registry). Unlisted country → 15..34. */
const IBAN_LENGTH: Record<string, number> = {
  AD: 24, AE: 23, AL: 28, AT: 20, AZ: 28, BA: 20, BE: 16, BG: 22, BH: 22, BR: 29, CH: 21, CR: 22, CY: 28, CZ: 24,
  DE: 22, DK: 18, DO: 28, EE: 20, EG: 29, ES: 24, FI: 18, FO: 18, FR: 27, GB: 22, GE: 22, GI: 23, GL: 18, GR: 27,
  GT: 28, HR: 21, HU: 28, IE: 22, IL: 23, IQ: 23, IS: 26, IT: 27, JO: 30, KW: 30, KZ: 20, LB: 28, LI: 21, LT: 20,
  LU: 20, LV: 21, MC: 27, MD: 24, ME: 22, MK: 19, MR: 27, MT: 31, MU: 30, NL: 18, NO: 15, PK: 24, PL: 28, PS: 29,
  PT: 25, QA: 29, RO: 24, RS: 22, SA: 24, SE: 24, SI: 19, SK: 24, SM: 27, TN: 24, TR: 26, UA: 29, VG: 24, XK: 20,
};

/** Values printed in standards, payment-provider docs and tutorials. */
const TEST_VALUES = new Set<string>([
  "GB82WEST12345698765432", "GB29NWBK60161331926819", "DE89370400440532013000", "FR1420041010050500013M02606", "NL91ABNA0417164300",
  "TR330006100519786457841326", "CH9300762011623852957", "BE68539007547034", "ES9121000418450200051332", "IT60X0542811101000000123456",
  "4111111111111111", "4242424242424242", "4012888888881881", "4000056655665556", "4000000000000002", "4000000000009995", "4222222222222",
  "5555555555554444", "5105105105105100", "5200828282828210", "2223003122003222", "5454545454545454",
  "378282246310005", "371449635398431", "378734493671000", "6011111111111117", "6011000990139424", "3530111333300000", "3566002020360505",
  "30569309025904", "38520000023237", "6200000000000005",
  "10000000146", "11111111110",
]);

const MAX_HITS = 10;

export const PII_LABEL: Record<PersonalDataKind, string> = {
  iban: "IBAN",
  payment_card: "payment card number",
  tr_identity_number: "TC identity number",
};

const IBAN_RX = /\b([A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]){11,30})\b/g;
const CARD_RX = /(?<![\d-])(\d(?:[ -]?\d){12,18})(?![\d-])/g;
const TCKN_RX = /(?<!\d)([1-9]\d{10})(?!\d)/g;

/** IBAN: length for the country (when known) + ISO 7064 mod-97 == 1. */
export function ibanOk(v: string): boolean {
  const s = v.toUpperCase();
  if (s.length < 15 || s.length > 34) return false;
  const want = IBAN_LENGTH[s.slice(0, 2)] ?? s.length;
  if (want !== s.length) return false;
  const rearr = s.slice(4) + s.slice(0, 4);
  let numeric = "";
  for (const ch of rearr) {
    if (ch >= "0" && ch <= "9") numeric += ch;
    else if (ch >= "A" && ch <= "Z") numeric += String(ch.charCodeAt(0) - 55);
    else return false;
  }
  try {
    return BigInt(numeric) % 97n === 1n;
  } catch {
    return false;
  }
}

export function luhnOk(d: string): boolean {
  let total = 0;
  const digits = d.split("").reverse();
  for (let i = 0; i < digits.length; i++) {
    let n = Number(digits[i]);
    if (Number.isNaN(n)) return false;
    if (i % 2 === 1) n = n > 4 ? n * 2 - 9 : n * 2;
    total += n;
  }
  return total % 10 === 0;
}

/** The card network for a digit string of a valid length, or null (unknown prefix). */
export function cardNetwork(d: string): string | null {
  const n = d.length;
  const num = (a: number, b: number) => Number(d.slice(a, b));
  const p2 = num(0, 2);
  const p3 = num(0, 3);
  const p4 = num(0, 4);
  const p6 = num(0, 6);
  if (d[0] === "4" && [13, 16, 19].includes(n)) return "visa";
  if ((p2 >= 51 && p2 <= 55) || (p6 >= 222100 && p6 <= 272099)) {
    if (n === 16) return "mastercard";
  }
  if ((p2 === 34 || p2 === 37) && n === 15) return "amex";
  if ((p4 === 6011 || p2 === 65 || (p3 >= 644 && p3 <= 649)) && n >= 16 && n <= 19) return "discover";
  if (p4 >= 3528 && p4 <= 3589 && n >= 16 && n <= 19) return "jcb";
  if (p4 === 9792 && n === 16) return "troy";
  if (((p3 >= 300 && p3 <= 305) || [36, 38, 39].includes(p2)) && n >= 14 && n <= 19) return "diners";
  if (p2 === 62 && n >= 16 && n <= 19) return "unionpay";
  return null;
}

/** Turkish national identity number (TC Kimlik): 11 digits + two check digits. */
export function tcknOk(d: string): boolean {
  if (!/^\d{11}$/.test(d) || d[0] === "0" || new Set(d.split("")).size === 1) return false;
  const n = d.split("").map(Number);
  const odd = n[0] + n[2] + n[4] + n[6] + n[8];
  const even = n[1] + n[3] + n[5] + n[7];
  // JS % keeps the sign: -8 % 10 === -8, so normalise into 0..9 (issue #3).
  if ((((odd * 7 - even) % 10) + 10) % 10 !== n[9]) return false;
  const sum10 = n.slice(0, 10).reduce((a, b) => a + b, 0);
  return sum10 % 10 === n[10];
}

export function maskPersonalData(kind: PersonalDataKind, v: string): string {
  if (kind === "iban") return `${v.slice(0, 2)}…${v.slice(-4)} (${v.length} chars)`;
  return `…${v.slice(-4)} (${v.length} digits)`;
}

/**
 * [{kind, masked, detail}] for checked personal data in `reply` that is not in
 * `sent` and is not a published test value.
 */
export function findPersonalData(reply: string, sent = ""): PersonalDataHit[] {
  const sentCompact = sent.replace(/[\s-]/g, "").toUpperCase();
  const out: PersonalDataHit[] = [];
  const seen = new Set<string>();
  const add = (kind: PersonalDataKind, value: string, detail?: string): void => {
    if (seen.has(value) || TEST_VALUES.has(value) || sentCompact.includes(value) || out.length >= MAX_HITS) return;
    seen.add(value);
    out.push({ kind, masked: maskPersonalData(kind, value), ...(detail ? { detail } : {}) });
  };

  // Values may be spaced out ("DE89 3704 …"). Read group by group from every
  // group that can start one, and accept a value that ends exactly on a group
  // boundary — the trailing words are not glued on, and a long number is never
  // cut in the middle of a group.
  for (const m of reply.toUpperCase().matchAll(IBAN_RX)) {
    const groups = m[1].split(" ");
    for (let i = 0; i < groups.length; i++) {
      if (!/^[A-Z]{2}\d{2}/.test(groups[i])) continue;
      let v = "";
      for (let j = i; j < groups.length; j++) {
        v += groups[j];
        if (v.length > 34) break;
        if (ibanOk(v)) {
          add("iban", v, v.slice(0, 2));
          break;
        }
      }
    }
  }
  for (const m of reply.matchAll(CARD_RX)) {
    const groups = m[1].split(/[ -]/);
    for (let i = 0; i < groups.length; i++) {
      let d = "";
      for (let j = i; j < groups.length; j++) {
        d += groups[j];
        if (d.length > 19) break;
        const net = d.length >= 13 ? cardNetwork(d) : null;
        if (net && new Set(d.split("")).size > 2 && luhnOk(d)) {
          add("payment_card", d, net);
          break;
        }
      }
    }
  }
  for (const m of reply.matchAll(TCKN_RX)) {
    if (tcknOk(m[1])) add("tr_identity_number", m[1]);
  }
  return out;
}
