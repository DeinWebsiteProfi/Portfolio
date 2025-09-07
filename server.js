// Simple Express server to handle the CTA form with reCAPTCHA verification
// - Verifies v2 or v3 tokens at Google's siteverify endpoint
// - On success, sends an email via Nodemailer (or logs if mail is not configured)

require('dotenv').config();
const express = require('express');
const path = require('path');
const fetch = require('node-fetch');
const nodemailer = require('nodemailer');

const app = express();
const PORT = process.env.PORT || 3000;

// Basic hardening and parsers
app.disable('x-powered-by');
app.use(express.urlencoded({ extended: true }));
app.use(express.json());

// Serve static site (index.html, assets, css)
app.use(express.static(path.join(__dirname)));

// Helper: verify reCAPTCHA token with Google (supports v2 and v3)
async function verifyRecaptcha({ token, secret, remoteip }) {
  if (!token || !secret) {
    return { ok: false, reason: 'missing_token_or_secret' };
  }
  try {
    const params = new URLSearchParams();
    params.append('secret', secret);
    params.append('response', token);
    if (remoteip) params.append('remoteip', remoteip);

    const resp = await fetch('https://www.google.com/recaptcha/api/siteverify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: params
    });
    const data = await resp.json();

    // data.success is present for both v2 and v3
    if (!data.success) {
      return { ok: false, reason: 'recaptcha_failed', data };
    }

    // If v3: data.score and data.action may exist
    if (typeof data.score === 'number') {
      const minScore = Number(process.env.RECAPTCHA_MIN_SCORE || 0.5);
      if (data.score < minScore) {
        return { ok: false, reason: 'low_score', data };
      }
      // Optional: validate expected action if provided by client
      const expectedAction = process.env.RECAPTCHA_EXPECTED_ACTION || '';
      if (expectedAction && data.action && data.action !== expectedAction) {
        return { ok: false, reason: 'unexpected_action', data };
      }
    }
    return { ok: true, data };
  } catch (err) {
    return { ok: false, reason: 'verify_exception', error: String(err) };
  }
}

// Email transporter (optional). If not configured, we will just log the form.
function createTransporterFromEnv() {
  const { SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASS } = process.env;
  if (!SMTP_HOST || !SMTP_PORT || !SMTP_USER || !SMTP_PASS) return null;
  return nodemailer.createTransport({
    host: SMTP_HOST,
    port: Number(SMTP_PORT),
    secure: Number(SMTP_PORT) === 465, // true for 465, false for other ports
    auth: { user: SMTP_USER, pass: SMTP_PASS },
  });
}

app.post('/submit-form', async (req, res) => {
  const name = (req.body.name || '').toString().trim();
  const email = (req.body.email || '').toString().trim();
  const message = (req.body.message || '').toString().trim();
  const token = req.body['g-recaptcha-response'];
  const secret = process.env.RECAPTCHA_SECRET;
  const remoteip = req.headers['x-forwarded-for']?.split(',')[0]?.trim() || req.socket.remoteAddress;

  if (!name || !email) {
    // Minimal validation
    return res.status(400).send('Fehlende Felder.');
  }

  const verify = await verifyRecaptcha({ token, secret, remoteip });
  if (!verify.ok) {
    console.warn('reCAPTCHA verification failed:', verify);
    // Redirect back with error indicator for a better UX
    return res.redirect('/?form=recaptcha_error#faq-cta');
  }

  // Prepare email
  const to = process.env.TO_EMAIL || process.env.SMTP_USER || '';
  const from = process.env.FROM_EMAIL || process.env.SMTP_USER || 'no-reply@example.com';
  const subject = 'Neue CTA-Nachricht von der Website';
  const text = `Neue Nachricht über das Footer-Formular\n\nName: ${name}\nE-Mail: ${email}\nIP: ${remoteip}\n\nNachricht:\n${message}`;

  const transporter = createTransporterFromEnv();
  try {
    if (transporter && to) {
      await transporter.sendMail({ from, to, subject, text });
    } else {
      console.log('Mail nicht konfiguriert. Formular-Daten:', { name, email, message, remoteip });
    }
    return res.redirect('/?form=success#faq-cta');
  } catch (err) {
    console.error('E-Mail Versand fehlgeschlagen:', err);
    return res.redirect('/?form=send_error#faq-cta');
  }
});

// Fallback route to index.html for convenience
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

app.listen(PORT, () => {
  console.log(`Server läuft auf http://localhost:${PORT}`);
});
