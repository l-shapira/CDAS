import { WebSocketServer } from "ws";
import { Server } from "socket.io";
import http from "http";

const server = http.createServer((req, res) => { res.end(req.url); });
export const wss = new WebSocketServer({ server, path: "/ws" });
const io = new Server(server);
io.on("connection", (socket) => {
  socket.on("chat", (msg: string) => msg);
  socket.on(process.env.EVENT as string, () => 0);
});
