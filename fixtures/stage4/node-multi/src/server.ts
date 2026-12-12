import Fastify from "fastify";
import fp from "fastify-plugin";
import userRoutes from "./plugins/users";

const app = Fastify();
app.register(userRoutes, { prefix: "/v1/users" });
app.register(fp(async (f: any) => { f.get("/shared", async () => "x"); }));
app.route({ method: ["GET", "HEAD"], url: "/status", handler: async () => ({ ok: true }) });
app.post("/hooks/payment", async (req: any) => {
  const ts = req.headers["webhook-timestamp"];
  return { ts };
});
app.get(/^\/files\/.*/ as any, async () => "regex");
export default app;
