import nodemailer from 'nodemailer';

/**
 * Lightweight mail helper.
 * When SMTP_HOST + SMTP_USER + SMTP_PASS are set, sends via nodemailer.
 * Otherwise local/dev logs the email instead, and production refuses with a
 * MailError so callers never report an email that was not sent.
 * Set FRONTEND_URL (or PUBLIC_APP_URL) to the public website origin for
 * invite / email links. CLIENT_URL / CORS_ORIGINS are used as fallbacks;
 * localhost is never chosen in production.
 * When EXPOSE_EMAIL_LINKS=1 (or non-production), auth APIs may return the link for QA.
 */
function isLocalHostUrl(url) {
  try {
    const host = new URL(url).hostname;
    return host === 'localhost' || host === '127.0.0.1' || host === '::1';
  } catch {
    return true;
  }
}

/** Canonical public web app — used when production env still points at localhost. */
const DEFAULT_PRODUCTION_APP_URL = 'https://chat.quantumlogicslimited.com';

export function appBaseUrl() {
  const candidates = [
    process.env.FRONTEND_URL,
    process.env.PUBLIC_APP_URL,
    ...String(process.env.CLIENT_URL || '').split(','),
    ...String(process.env.CORS_ORIGINS || '').split(','),
  ]
    .map((s) => String(s || '').trim().replace(/\/$/, ''))
    .filter(Boolean);

  const httpsPublic = candidates.find((u) => /^https:\/\//i.test(u) && !isLocalHostUrl(u));
  if (httpsPublic) return httpsPublic;

  const anyPublic = candidates.find((u) => !isLocalHostUrl(u));
  if (anyPublic) return anyPublic;

  if (process.env.NODE_ENV === 'production' || process.env.VERCEL === '1') {
    return DEFAULT_PRODUCTION_APP_URL;
  }

  return candidates[0] || 'http://localhost:5173';
}

export function shouldExposeEmailLinks() {
  return process.env.EXPOSE_EMAIL_LINKS === '1' || process.env.NODE_ENV !== 'production';
}

export function smtpConfigured() {
  return Boolean(process.env.SMTP_HOST && process.env.SMTP_USER && process.env.SMTP_PASS);
}

/** Email could not be sent. `message` is safe to show to the user. */
export class MailError extends Error {
  constructor(message, status) {
    super(message);
    this.name = 'MailError';
    this.status = status;
  }
}

/** Throws if this server has no way to deliver email (or to hand the link back for QA). */
export function assertMailAvailable() {
  if (smtpConfigured() || shouldExposeEmailLinks()) return;
  console.error('[mail] SMTP_HOST, SMTP_USER and SMTP_PASS are not set, so no email can be sent');
  throw new MailError("This server isn't set up to send email yet, so nothing was sent.", 503);
}

let transporter;

function getTransporter() {
  if (!smtpConfigured()) return null;
  if (!transporter) {
    transporter = nodemailer.createTransport({
      host: process.env.SMTP_HOST,
      port: Number(process.env.SMTP_PORT || 587),
      secure: process.env.SMTP_SECURE === '1' || Number(process.env.SMTP_PORT) === 465,
      auth: {
        user: process.env.SMTP_USER,
        pass: process.env.SMTP_PASS,
      },
      // nodemailer waits up to 2 minutes by default, longer than a serverless
      // function lives, which would turn a bad host into an unexplained timeout.
      connectionTimeout: 10_000,
      greetingTimeout: 10_000,
      socketTimeout: 15_000,
    });
  }
  return transporter;
}

/**
 * Resolves to true once the mail server has accepted the email, or false when
 * it was only logged (local/dev without SMTP). Throws MailError otherwise.
 */
export async function sendAppMail({ to, subject, text }) {
  assertMailAvailable();
  const transport = getTransporter();
  if (!transport) {
    console.log('[mail]', JSON.stringify({ to, subject, text, at: new Date().toISOString() }));
    return false;
  }

  const from = process.env.SMTP_FROM || process.env.SMTP_USER;
  try {
    await transport.sendMail({ from, to, subject, text });
  } catch (err) {
    console.error(`[mail] could not send "${subject}":`, err.message);
    throw new MailError("The email couldn't be sent. Please try again in a few minutes.", 502);
  }
  return true;
}
