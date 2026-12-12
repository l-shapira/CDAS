import express from "express";
import { recordAudit } from "./audit";
import { chargeCard } from "./billing";

const app = express();
app.use(express.json());

export interface OrderDto { id: string; total: number; }

export function createOrder(req: any, res: any) {
  const order: OrderDto = { id: String(req.body.id), total: Number(req.body.total) };
  chargeCard(order.total);
  recordAudit("order.created", order.id);
  res.status(201).json(order);
}

export function refundOrder(req: any, res: any) {
  chargeCard(-Number(req.body.total));
  recordAudit("order.refunded", String(req.body.id));
  res.status(200).json({ ok: true });
}

export function adjustOrder(req: any, res: any) {
  chargeCard(Number(req.body.delta));
  res.status(200).json({ ok: true });
}

app.post("/orders", createOrder);
app.post("/orders/refund", refundOrder);
app.post("/orders/adjust", adjustOrder);

export default app;
