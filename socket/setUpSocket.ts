import { Server } from "socket.io";

export default function setUpSocket(server: import("node:http").Server) {
  const io = new Server(server);

  io.on("connection", (socket) => {
    console.log("socket connected:", socket.id);
    socket.emit("message", "welcome");

    socket.on("message", (data: unknown) => {
      if (typeof data !== "string" || data.trim().length === 0 || data.length > 4000) return;
      console.log("message received:", data);
      io.emit("message", data);
    });

    socket.on("disconnect", (reason) => {
      console.log("socket disconnected:", socket.id, reason);
    });
  });

  return io;
}
