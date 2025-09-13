import jwt from "jsonwebtoken";
import crypto from "crypto";
import { PrismaClient } from "@prisma/client";

const prisma = new PrismaClient();

const JWT_SECRET = process.env.JWT_SECRET || "replace_this_secret";
const ACCESS_TOKEN_EXP_SECONDS = Number(
  process.env.ACCESS_TOKEN_EXP_SECONDS || 15 * 60,
); // 15 min
const REFRESH_TOKEN_EXP_DAYS = Number(process.env.REFRESH_TOKEN_EXP_DAYS || 7); // 7 days

export function createAccessTokenPayload(userId: string) {
  return { sub: userId };
}

export function signAccessToken(userId: string) {
  const payload = createAccessTokenPayload(userId);
  const token = jwt.sign(payload, JWT_SECRET, {
    expiresIn: `${ACCESS_TOKEN_EXP_SECONDS}s`,
  });
  const expiresAt = new Date(Date.now() + ACCESS_TOKEN_EXP_SECONDS * 1000);
  return { token, expiresAt };
}

export function verifyAccessToken(token: string) {
  try {
    const decoded = jwt.verify(token, JWT_SECRET) as any;
    return { ok: true, payload: decoded };
  } catch (err) {
    return { ok: false, error: err };
  }
}

export function generateRefreshTokenString() {
  // 48 bytes -> 96 hex chars; sufficiently random
  return crypto.randomBytes(48).toString("hex");
}

export async function createRefreshTokenForUser(userId: string) {
  const tokenString = generateRefreshTokenString();
  const expiresAt = new Date(
    Date.now() + REFRESH_TOKEN_EXP_DAYS * 24 * 60 * 60 * 1000,
  );
  const rec = await prisma.refreshToken.create({
    data: {
      token: tokenString,
      userId,
      expiresAt,
    },
  });
  return rec;
}

export async function revokeRefreshToken(tokenString: string) {
  return prisma.refreshToken.updateMany({
    where: { token: tokenString },
    data: { revoked: true },
  });
}

export async function revokeAllRefreshTokensForUser(userId: string) {
  return prisma.refreshToken.updateMany({
    where: { userId, revoked: false },
    data: { revoked: true },
  });
}

export async function storeAccessToken(
  userId: string,
  token: string,
  expiresAt: Date,
) {
  return prisma.accessToken.create({
    data: { token, userId, expiresAt },
  });
}

export async function revokeAccessTokensByUser(userId: string) {
  return prisma.accessToken.updateMany({
    where: { userId, revoked: false },
    data: { revoked: true },
  });
}

export async function revokeAccessToken(token: string) {
  return prisma.accessToken.updateMany({
    where: { token },
    data: { revoked: true },
  });
}
