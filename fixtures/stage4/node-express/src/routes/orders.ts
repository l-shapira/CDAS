import { Router } from "express";
import { chargeCustomer, ledger } from "../payments";

export interface Order {
  id: string;
  accountId: string;
  total: number;
  isPaid: boolean;
  createdAt: Date;
  lines: { sku: string; price: string; qty: number }[];
  payment: { amount: string; fees: { tax: string } };
  costCenterCode: string;
  discounted: boolean;
  hasBalance: boolean;
  refundIssuedAt: Date;
}

const router = Router();

router.get("/orders", (_req, res) => res.json([]));
router.post("/orders", async (req, res) => {
  const order = req.body as Order;
  await chargeCustomer(order.total, order.id);
  ledger.post({ account: order.accountId, amount: order.payment.amount });
  res.status(201).json(order);
});
router.get("/orders/:id", (req, res) => res.json({ id: req.params.id }));

export default router;
