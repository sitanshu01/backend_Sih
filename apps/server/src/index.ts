import { PrismaClient } from "@prisma/client";
import bcrypt from "bcryptjs";
import "dotenv/config";

import cors from "cors";
import express, { type Request, type Response } from "express";
import { authenticate, type AuthRequest } from "./middleware/middleware";
import {
  createRefreshTokenForUser,
  revokeAccessTokensByUser,
  revokeAllRefreshTokensForUser,
  revokeRefreshToken,
  signAccessToken,
  storeAccessToken,
} from "./routes/auth";
import { RoleName } from "prisma/generated/enums";

const app = express();
const SALT_ROUNDS = 10;
const port = process.env.PORT || 3000;
const prisma = new PrismaClient();

app.use(
  cors({
    origin: process.env.CORS_ORIGIN || "",
    methods: ["GET", "POST", "OPTIONS"],
  }),
);

app.use(express.json());

app.get("/", (_req: Request, res: Response) => {
  res.status(200).send("OK");
});

app.post("/auth/signup", async (req: Request, res: Response) => {
  const { email, password } = req.body as {
    email: string;
    password: string;
  };
  if (!email || !password)
    return res.status(400).json({ message: "email, password, role required" });

  const roleRow = await prisma.role.findUnique({
    where: { name: RoleName.PATIENT },
  });
  if (!roleRow) return res.status(400).json({ message: "role not found" });

  const existing = await prisma.user.findUnique({ where: { email } });
  if (existing)
    return res.status(409).json({ message: "email already in use" });

  const hash = await bcrypt.hash(password, SALT_ROUNDS);
  const user = await prisma.user.create({
    data: {
      email,
      passwordHash: hash,
      roleId: roleRow.id,
    },
  });

  return res
    .status(201)
    .json({ id: user.id, email: user.email, role: roleRow.name });
});

app.post("/auth/login", async (req: Request, res: Response) => {
  const { email, password } = req.body as { email: string; password: string };
  if (!email || !password)
    return res.status(400).json({ message: "email and password required" });

  try {
    const user = await prisma.user.findUnique({ where: { email } });
    if (!user) return res.status(401).json({ message: "invalid credentials" });

    const ok = await bcrypt.compare(password, user.passwordHash);
    if (!ok) return res.status(401).json({ message: "invalid credentials" });

    const { token: accessToken, expiresAt } = signAccessToken(user.id);
    await storeAccessToken(user.id, accessToken, expiresAt);

    const refresh = await createRefreshTokenForUser(user.id);

    return res.json({ accessToken, refreshToken: refresh.token, expiresAt });
  } catch (error) {
    console.log(error);
    res.json({
      error: "Something went worng. Please try again later",
    });
  }
});

app.post("/auth/refresh", async (req: Request, res: Response) => {
  const { refreshToken } = req.body as { refreshToken: string };
  if (!refreshToken)
    return res.status(400).json({ message: "refreshToken required" });

  try {
    const found = await prisma.refreshToken.findUnique({
      where: { token: refreshToken },
    });
    if (!found)
      return res.status(401).json({ message: "invalid refresh token" });
    if (found.revoked)
      return res.status(401).json({ message: "refresh token revoked" });
    if (found.expiresAt < new Date())
      return res.status(401).json({ message: "refresh token expired" });

    const userId = found.userId;

    const { token: accessToken, expiresAt } = signAccessToken(userId);
    await storeAccessToken(userId, accessToken, expiresAt);

    await revokeRefreshToken(refreshToken);
    const newRefresh = await createRefreshTokenForUser(userId);

    return res.json({ accessToken, refreshToken: newRefresh.token, expiresAt });
  } catch (error) {
    console.log(error);
    res.json({
      error: "Something went worng. Please try again later",
    });
  }
});

// single device
app.post("/auth/logout", async (req: Request, res: Response) => {
  const refreshToken = req.headers.refreshToken;
  if (!refreshToken) {
    return res.status(400).json({ message: "refreshToken required" });
  }
  try {
    await revokeRefreshToken(refreshToken as string);
    return res.json({ ok: true });
  } catch (err) {
    console.log(err);
    res.json({
      error: "Something went worng. Please try again later",
    });
  }
});

// multiple devices
app.post(
  "/auth/logout-all",
  authenticate,
  async (req: AuthRequest, res: Response) => {
    const userId = req.user!.id;
    try {
      await revokeAllRefreshTokensForUser(userId);
      await revokeAccessTokensByUser(userId);
      return res.json({ ok: true });
    } catch (error) {
      console.log(error);
    }
  },
);

app.listen(port, () => {
  console.log(`Server is running on port ${port}`);
});
