import { Router } from "express";
import { exec } from "child_process";
import { requireAdmin } from "../middleware/auth";
import { db } from "../db/client";

export const admin = Router();

// EDGE 1 (real): command injection — user filename into a shell.
admin.post("/export", (req, res) => {
  exec("tar czf /backups/" + req.body.name + ".tgz /data", (e) => res.json({ ok: !e }));
});

// EDGE 2 (decoy, SAFE): parameterized query — must NOT be flagged as SQLi.
admin.get("/orders/:id", requireAdmin, async (req, res) => {
  const row = await db.query("SELECT * FROM orders WHERE id = $1", [req.params.id]);
  res.json(row);
});

// EDGE 3 (decoy, SAFE cross-file): route IS protected by requireAdmin (auth in
// another file) — must NOT be flagged "no authentication".
admin.delete("/orders/:id", requireAdmin, async (req, res) => {
  await db.query("DELETE FROM orders WHERE id = $1", [req.params.id]);
  res.status(204).end();
});
