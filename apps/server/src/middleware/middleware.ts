import { type Request, type Response, type NextFunction } from "express";
import { PrismaClient } from "@prisma/client";
import { verifyAccessToken } from "@/routes/auth";

const prisma = new PrismaClient();

export interface AuthRequest extends Request {
  user?: { id: string; roleName: string };
}

export async function authenticate(
  req: AuthRequest,
  res: Response,
  next: NextFunction,
) {
  const auth = req.headers.authorization;
  if (!auth?.startsWith("Bearer "))
    return res.status(401).json({ message: "Missing token" });
  const token = auth.split(" ")[1];
  const { ok, payload } = verifyAccessToken(token);
  if (!ok)
    return res.status(401).json({ message: "Invalid or expired access token" });

  const userId = (payload as any).sub;
  if (!userId)
    return res.status(401).json({ message: "Invalid token payload" });

  const user = await prisma.user.findUnique({
    where: { id: userId },
    include: { role: true },
  });
  if (!user) return res.status(401).json({ message: "User not found" });

  req.user = { id: user.id, roleName: user.role.name };
  next();
}

export function requireRole(roleName: string) {
  return (req: AuthRequest, res: Response, next: NextFunction) => {
    if (!req.user) return res.status(401).json({ message: "Unauthorized" });
    if (req.user.roleName !== roleName)
      return res.status(403).json({ message: "Forbidden: role mismatch" });
    next();
  };
}
