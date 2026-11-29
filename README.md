# Socket chat demo

A small Socket.IO chat server served by Express, with a browser client in `public/`.

## Run the app

Install dependencies and start the server with Bun:

```sh
bun install
bun run start
```

Open <http://localhost:3000>. Set `PORT` to use a different port.

`test.ts` is a standalone raw TCP WebSocket protocol prototype; it is separate from
the Socket.IO app and is not started by the command above.
