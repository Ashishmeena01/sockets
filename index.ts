import express from "express";
import { createServer } from "node:http";
import path from "node:path";
import setUpSocket from "./socket/setUpSocket";

const app = express();
app.use(express.static(path.join(import.meta.dirname, "public")));

const server = createServer(app);
setUpSocket(server);

const port = Number(process.env.PORT ?? 3000);
server.listen(port, () => {
  console.log(`Server is listening on port ${port}`);
});
