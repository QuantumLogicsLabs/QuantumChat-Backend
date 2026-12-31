import crypto from 'crypto';
import User, { KEY_SET_SIZE } from '../models/User.js';
import {
  generate2faTempToken,
  generateToken,
  rememberMeExpiresIn,
  verifyToken,
} from '../utils/generateToken.js';
import {
  appBaseUrl,
  assertMailAvailable,
  sendAppMail,
  shouldExposeEmailLinks,
  smtpConfigured,
} from '../utils/mail.js';
import { buildOtpauthUrl, generateTotpSecret, verifyTotp } from '../utils/totp.js';
import { registerSession } from './sessionController.js';
import { generateTransliteratedNames } from '../services/transliterationService.js';

const HEX_64 = /^[0-9a-f]{64}$/i;

function validateKeySet(publicKeys) {
  return Array.isArray(publicKeys) && publicKeys.length === KEY_SET_SIZE && publicKeys.every((k) => HEX_64.test(k));
}

function hashToken(token) {
  return crypto.createHash('sha256').update(token).digest('hex');
}

async function issueSession(user, req, { deviceLabel, rememberMe = true } = {}) {
  user.lastLoginAt = new Date();
  await User.updateOne({ _id: user._id }, { $set: { lastLoginAt: user.lastLoginAt } });
  const deviceSession = await registerSession(user._id, req, { deviceLabel });
  const expiresIn = rememberMe ? rememberMeExpiresIn() : process.env.JWT_EXPIRES_IN || '30d';
  const token = generateToken(user._id, { expiresIn, sessionId: deviceSession.sessionId });
  return {
    token,
    user: user.toSelfJSON(),
    sessionId: deviceSession.sessionId,
    expiresIn,
  };
}

export async function register(req, res) {
  try {
    const { username, email, password, publicKeys, displayName, dateOfBirth, timezone, preferredLanguage, referralCode } = req.body;
    const normalizedUsername = String(username || '').trim();
    const normalizedEmail = String(email || '').trim().toLowerCase();

    if (!username || !email || !password || !publicKeys) {
      return res.status(400).json({
        success: false,
        error: 'username, email, password and publicKeys are all required',
      });
    }
    if (normalizedUsername.toLowerCase() === 'quantumai' || normalizedEmail === 'quantumai@system.quantumchat') {
      return res.status(409).json({ success: false, error: 'QuantumAI is a reserved system identity' });
    }
    if (password.length < 8) {
      return res.status(400).json({ success: false, error: 'Password must be at least 8 characters' });
    }
    if (!validateKeySet(publicKeys)) {
      return res.status(400).json({
        success: false,
        error: `publicKeys must be an array of ${KEY_SET_SIZE} 64-character hex X25519 public keys`,
      });
    }

    let parsedDob = null;
    if (dateOfBirth) {
      parsedDob = new Date(dateOfBirth);
      if (Number.isNaN(parsedDob.getTime()) || parsedDob > new Date()) {
        return res.status(400).json({ success: false, error: 'Enter a valid date of birth, or leave it blank' });
      }
    }
    let resolvedTimezone = 'UTC';
    if (timezone) {
      try {
        Intl.DateTimeFormat(undefined, { timeZone: timezone });
        resolvedTimezone = String(timezone).slice(0, 64);
      } catch {
        // Fall back to UTC rather than blocking registration over a bad timezone guess.
      }
    }

    let resolvedLang = 'en';
    if (preferredLanguage) {
      const cleanLang = String(preferredLanguage).trim().toLowerCase();
      if (/^[a-z]{2,3}(-[a-z0-9]+)?$/i.test(cleanLang) && cleanLang.length <= 10) {
        resolvedLang = cleanLang;
      }
    }

    const existing = await User.findOne({
      $or: [{ email: normalizedEmail }, { username: { $regex: new RegExp(`^${normalizedUsername.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}$`, 'i') } }],
    });
    if (existing) {
      return res.status(409).json({ success: false, error: 'Username or email already in use' });
    }

    const cleanDisplayName = typeof displayName === 'string' ? displayName.trim().slice(0, 60) : '';
    const nameToTransliterate = cleanDisplayName || normalizedUsername;
    let transliteratedNames = {};
    try {
      transliteratedNames = await generateTransliteratedNames(nameToTransliterate);
    } catch {
      // Gracefully fall back to empty object on failure
    }

    // Referral is best-effort — an invalid/expired code never blocks signup,
    // it's simply ignored and the account is created without an inviter.
    let referrer = null;
    const referralCodeRaw = typeof referralCode === 'string' ? referralCode.trim().toLowerCase() : '';
    if (referralCodeRaw) {
      referrer = await User.findOne({
        referralCode: referralCodeRaw,
        isSystemUser: { $ne: true },
      }).select('_id');
    }

    const user = new User({
      username: normalizedUsername,
      email: normalizedEmail,
      password,
      displayName: cleanDisplayName,
      transliteratedNames,
      dateOfBirth: parsedDob,
      timezone: resolvedTimezone,
      preferredLanguage: resolvedLang,
      publicKeys: publicKeys.map((k) => k.toLowerCase()),
      lastLoginAt: new Date(),
      emailVerified: false,
      referredBy: referrer ? referrer._id : undefined,
    });
    const verifyTokenRaw = user.createEmailVerifyToken();
    await user.save();

    const verifyUrl = `${appBaseUrl()}/verify-email?token=${verifyTokenRaw}`;
    // The account already exists at this point, so a mail problem must not fail
    // the signup. The user can resend the email from the app.
    const emailSent = await sendAppMail({
      to: user.email,
      subject: 'Verify your QuantumChat email',
      text: `Welcome to QuantumChat.\n\nVerify your email:\n${verifyUrl}\n\nThis link expires in 24 hours.`,
    }).catch(() => false);

    const token = generateToken(user._id);
    const payload = { token, user: user.toSelfJSON(), emailSent };
    if (shouldExposeEmailLinks()) payload.verifyUrl = verifyUrl;

    res.status(201).json({ success: true, data: payload });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
}

export async function login(req, res) {
  try {
    const { email, password, deviceLabel, rememberMe } = req.body;
    if (!email || !password) {
      return res.status(400).json({ success: false, error: 'email and password are required' });
    }

    const user = await User.findOne({ email: email.toLowerCase() }).select('+password +totpSecret');
    if (!user || user.isSystemUser || !user.password || !(await user.comparePassword(password))) {
      return res.status(401).json({ success: false, error: 'Invalid email or password' });
    }

    const staySignedIn = rememberMe !== false;

    if (user.totpEnabled) {
      const tempToken = generate2faTempToken(user._id);
      return res.json({
        success: true,
        data: {
          requires2fa: true,
          tempToken,
          rememberMe: staySignedIn,
        },
      });
    }

    const session = await issueSession(user, req, { deviceLabel, rememberMe: staySignedIn });
    res.json({ success: true, data: session });
  } catch (err) {
    console.error('login failed:', err);
    res.status(500).json({ success: false, error: err.message });
  }
}

export async function setup2fa(req, res) {
  try {
    const user = await User.findById(req.user._id).select('+totpSecret');
    if (!user) return res.status(404).json({ success: false, error: 'User not found' });
    if (user.totpEnabled) {
      return res.status(400).json({ success: false, error: '2FA is already enabled' });
    }

    const secret = generateTotpSecret();
    user.totpSecret = secret;
    await user.save({ validateBeforeSave: false });

    const otpauthUrl = buildOtpauthUrl({ secret, email: user.email });
    res.json({ success: true, data: { otpauthUrl, secret } });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
}

export async function enable2fa(req, res) {
  try {
    const token = String(req.body?.token || '').trim();
    if (!token) return res.status(400).json({ success: false, error: 'token is required' });

    const user = await User.findById(req.user._id).select('+totpSecret');
    if (!user) return res.status(404).json({ success: false, error: 'User not found' });
    if (user.totpEnabled) {
      return res.status(400).json({ success: false, error: '2FA is already enabled' });
    }
    if (!user.totpSecret) {
      return res.status(400).json({ success: false, error: 'Run 2FA setup first' });
    }
    if (!verifyTotp(user.totpSecret, token)) {
      return res.status(401).json({ success: false, error: 'Invalid authenticator code' });
    }

    user.totpEnabled = true;
    await user.save({ validateBeforeSave: false });
    res.json({ success: true, data: { user: user.toSelfJSON(), message: '2FA enabled' } });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
}

export async function disable2fa(req, res) {
  try {
    const { password, token } = req.body || {};
    if (!password || !token) {
      return res.status(400).json({ success: false, error: 'password and token are required' });
    }

    const user = await User.findById(req.user._id).select('+password +totpSecret');
    if (!user || !(await user.comparePassword(password))) {
      return res.status(401).json({ success: false, error: 'Invalid password' });
    }
    if (!user.totpEnabled) {
      return res.status(400).json({ success: false, error: '2FA is not enabled' });
    }
    if (!verifyTotp(user.totpSecret, token)) {
      return res.status(401).json({ success: false, error: 'Invalid authenticator code' });
    }

    await User.updateOne(
      { _id: user._id },
      { $set: { totpEnabled: false }, $unset: { totpSecret: 1 } }
    );
    const refreshed = await User.findById(user._id);
    res.json({ success: true, data: { user: refreshed.toSelfJSON(), message: '2FA disabled' } });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
}

export async function verify2fa(req, res) {
  try {
    const { tempToken, token, deviceLabel, rememberMe } = req.body || {};
    if (!tempToken || !token) {
      return res.status(400).json({ success: false, error: 'tempToken and token are required' });
    }

    let payload;
    try {
      payload = verifyToken(String(tempToken));
    } catch {
      return res.status(401).json({ success: false, error: 'Invalid or expired 2FA session' });
    }
    if (payload.purpose !== '2fa' || !payload.id) {
      return res.status(401).json({ success: false, error: 'Invalid or expired 2FA session' });
    }

    const user = await User.findById(payload.id).select('+totpSecret');
    if (!user || user.isSystemUser || !user.totpEnabled || !user.totpSecret) {
      return res.status(401).json({ success: false, error: 'Invalid or expired 2FA session' });
    }
    if (!verifyTotp(user.totpSecret, token)) {
      return res.status(401).json({ success: false, error: 'Invalid authenticator code' });
    }

    const session = await issueSession(user, req, {
      deviceLabel,
      rememberMe: rememberMe !== false,
    });
    res.json({ success: true, data: session });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
}

export async function me(req, res) {
  // Sliding session: issue a fresh token so active users stay signed in.
  const tokenOptions = { expiresIn: rememberMeExpiresIn() };
  if (req.sessionId) {
    tokenOptions.sessionId = req.sessionId;
  }
  const token = generateToken(req.user._id, tokenOptions);
  res.json({
    success: true,
    data: {
      user: req.user.toSelfJSON(),
      token,
      ...(req.sessionId ? { sessionId: req.sessionId } : {}),
    },
  });
}

export async function changePassword(req, res) {
  try {
    const { currentPassword, newPassword } = req.body || {};
    if (!currentPassword || !newPassword) {
      return res.status(400).json({ success: false, error: 'currentPassword and newPassword are required' });
    }
    if (String(newPassword).length < 8) {
      return res.status(400).json({ success: false, error: 'New password must be at least 8 characters' });
    }
    const user = await User.findById(req.user._id).select('+password');
    if (!user || !(await user.comparePassword(currentPassword))) {
      return res.status(401).json({ success: false, error: 'Current password is incorrect' });
    }
    user.password = newPassword;
    await user.save();
    res.json({ success: true, data: { message: 'Password updated' } });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
}

export async function forgotPassword(req, res) {
  try {
    const email = String(req.body?.email || '')
      .trim()
      .toLowerCase();
    const generic = {
      success: true,
      data: {
        message: smtpConfigured()
          ? 'If an account exists for that email, we sent it a password reset link. Check your spam folder too. This only resets login access — message keys stay on your devices.'
          : 'If an account exists for that email, password reset instructions were generated. This only resets login access — message keys stay on your devices.',
      },
    };
    if (!email) return res.status(400).json({ success: false, error: 'email is required' });
    // Checked before the lookup so the answer never reveals whether the account exists.
    assertMailAvailable();

    const user = await User.findOne({ email });
    if (!user || user.isSystemUser) return res.json(generic);

    const resetToken = user.createPasswordResetToken();
    await user.save({ validateBeforeSave: false });
    const resetUrl = `${appBaseUrl()}/reset-password?token=${resetToken}`;
    await sendAppMail({
      to: user.email,
      subject: 'Reset your QuantumChat password',
      text: `Reset your password (expires in 1 hour):\n${resetUrl}\n\nThis does not restore encrypted message keys. Keep your keys.txt backup safe.`,
    });

    if (shouldExposeEmailLinks()) generic.data.resetUrl = resetUrl;
    res.json(generic);
  } catch (err) {
    res.status(err.status || 500).json({ success: false, error: err.message });
  }
}

export async function resetPassword(req, res) {
  try {
    const { token, newPassword } = req.body || {};
    if (!token || !newPassword) {
      return res.status(400).json({ success: false, error: 'token and newPassword are required' });
    }
    if (String(newPassword).length < 8) {
      return res.status(400).json({ success: false, error: 'Password must be at least 8 characters' });
    }
    const hashed = hashToken(String(token));
    const user = await User.findOne({
      passwordResetToken: hashed,
      passwordResetExpires: { $gt: new Date() },
    }).select('+password +passwordResetToken +passwordResetExpires');
    if (!user) {
      return res.status(400).json({ success: false, error: 'Reset link is invalid or expired' });
    }
    user.password = newPassword;
    user.passwordResetToken = undefined;
    user.passwordResetExpires = undefined;
    await user.save();
    res.json({
      success: true,
      data: {
        message: 'Password reset. Log in with your new password. Local encryption keys are unchanged.',
      },
    });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
}

export async function verifyEmail(req, res) {
  try {
    const token = String(req.body?.token || req.query?.token || '');
    if (!token) return res.status(400).json({ success: false, error: 'token is required' });
    const hashed = hashToken(token);
    const user = await User.findOne({
      emailVerifyToken: hashed,
      emailVerifyExpires: { $gt: new Date() },
    }).select('+emailVerifyToken +emailVerifyExpires');
    if (!user) {
      return res.status(400).json({ success: false, error: 'Verification link is invalid or expired' });
    }
    user.emailVerified = true;
    user.emailVerifyToken = undefined;
    user.emailVerifyExpires = undefined;
    await user.save();
    res.json({ success: true, data: { user: user.toSelfJSON(), message: 'Email verified' } });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
}

export async function resendVerification(req, res) {
  try {
    const user = await User.findById(req.user._id).select('+emailVerifyToken +emailVerifyExpires');
    if (!user) return res.status(404).json({ success: false, error: 'User not found' });
    if (user.emailVerified) {
      return res.json({ success: true, data: { message: 'Email already verified', user: user.toSelfJSON() } });
    }
    const verifyTokenRaw = user.createEmailVerifyToken();
    await user.save({ validateBeforeSave: false });
    const verifyUrl = `${appBaseUrl()}/verify-email?token=${verifyTokenRaw}`;
    const emailSent = await sendAppMail({
      to: user.email,
      subject: 'Verify your QuantumChat email',
      text: `Verify your email:\n${verifyUrl}\n\nExpires in 24 hours.`,
    });
    const data = {
      message: emailSent
        ? 'Verification email sent. Check your inbox and spam folder.'
        : 'Verification link generated (this server does not send email)',
      user: user.toSelfJSON(),
    };
    if (shouldExposeEmailLinks()) data.verifyUrl = verifyUrl;
    res.json({ success: true, data });
  } catch (err) {
    res.status(err.status || 500).json({ success: false, error: err.message });
  }
}

/**
 * Public (unauthenticated) preview of who an invite link belongs to, shown
 * on the registration page before the visitor creates an account. Never
 * exposes anything beyond username/displayName/avatar-presence — same
 * minimal-disclosure shape as the group invite preview.
 */
export async function referralPreview(req, res) {
  try {
    const code = String(req.params.code || '').trim().toLowerCase();
    if (!code) return res.status(400).json({ success: false, error: 'Referral code required' });
    const referrer = await User.findOne({
      referralCode: code,
      isSystemUser: { $ne: true },
    }).select('username displayName avatarPath');
    if (!referrer) {
      return res.status(404).json({ success: false, error: 'Invite link not found or expired' });
    }
    res.json({
      success: true,
      data: {
        username: referrer.username,
        displayName: referrer.displayName || '',
        hasAvatar: Boolean(referrer.avatarPath),
      },
    });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
}
