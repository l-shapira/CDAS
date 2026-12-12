import express from "express";
import ordersRouter from "./routes/orders";
import { webhooks } from "./routes/webhooks";
import registerAdmin from "./routes/admin";

const app = express();
const API = "/api";
app.use(express.json());
app.use(API, ordersRouter);
app.use("/webhooks", webhooks);
registerAdmin(app);

app.get("/health", (_req, res) => res.send("ok"));
app.route("/items/:id").get(getItem).put(putItem);

const verb = process.env.VERB ?? "get";
(app as any)[verb]("/dynamic-verb", (_req: unknown, res: any) => res.end());
app.get(process.env.SECRET_PATH as string, (_req, res) => res.end());

function getItem(_req: unknown, res: any) { res.json({}); }
function putItem(_req: unknown, res: any) { res.json({}); }

export default app;
