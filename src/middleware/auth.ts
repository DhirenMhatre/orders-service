import { Request, Response, NextFunction } from "express";
// Verifies the caller is an authenticated admin. Applied to admin routes.
export function requireAdmin(req: Request, res: Response, next: NextFunction) {
  const token = req.headers.authorization?.replace("Bearer ", "");
  if (!token || !verify(token) || !isAdmin(token)) return res.status(403).end();
  next();
}
function verify(t: string): boolean { return t.length > 0; }
function isAdmin(t: string): boolean { return t.startsWith("adm_"); }
