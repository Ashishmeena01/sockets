import express from "express";
import { createServer } from "node:http";
import path from "node:path";
import "dotenv/config";
import jwt from "jsonwebtoken";
import setUpSocket from "./socket/setUpSocket";

const app = express();
app.use(express.static(path.join(import.meta.dirname, "public")));
const server = createServer(app);
setUpSocket(server);

app.get("/healthz", (_req, res) => {
  res.set("Cache-Control", "no-store").json({ status: "ok" });
});

app.get("/gettoken", (_req, res, next) => {
  const secret = process.env.JWT_SECRET;
  if (!secret) {
    return next(new Error("JWT_SECRET is not configured"));
  }

  try {
    const token = jwt.sign({ userId: 1 }, secret, { expiresIn: "1h" });
    res.set("Cache-Control", "no-store").send(token);
  } catch (error) {
    next(error);
  }
});

app.get("/verifytoken", (req, res, next) => {
  const authorization = req.headers.authorization;
  if (!authorization) {
    return res.status(401).json({ error: "Authorization token is required" });
  }

  const secret = process.env.JWT_SECRET;
  if (!secret) {
    return next(new Error("JWT_SECRET is not configured"));
  }

  try {
    const token = authorization.replace(/^Bearer\s+/i, "");
    const decoded = jwt.verify(token, secret);
    res.json({ valid: true, payload: decoded });
  } catch (error) {
    next(error);
  }
});

app.use(
  (
    err: unknown,
    _req: express.Request,
    res: express.Response,
    _next: express.NextFunction,
  ) => {
    console.error(err);
    res.status(500).send("Internal Server Error");
  },
);

const port = Number(process.env.PORT ?? 3000);
server.listen(port, () => {
  console.log(`Server is listening on port ${port}`);
});
