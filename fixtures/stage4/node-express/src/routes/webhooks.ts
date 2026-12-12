import express, { Router } from "express";
import crypto from "crypto";
import Stripe from "stripe";

export const webhooks = Router();
const stripe = new Stripe(process.env.STRIPE_KEY as string);
const processedEvents = new Set<string>();

webhooks.post("/stripe", express.raw({ type: "application/json" }), (req, res) => {
  const sig = req.headers["stripe-signature"] as string;
  const event = stripe.webhooks.constructEvent(req.body, sig, process.env.STRIPE_WEBHOOK_SECRET as string);
  if (processedEvents.has(event.id)) return res.sendStatus(200);
  processedEvents.add(event.id);
  res.sendStatus(200);
});

webhooks.post("/github", handleGithub);

function handleGithub(req: any, res: any) {
  const expected = crypto.createHmac("sha256", process.env.GITHUB_SECRET as string).update(req.body).digest("hex");
  const given = req.headers["x-hub-signature-256"];
  if (!crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(given))) return res.sendStatus(401);
  res.sendStatus(204);
}

webhooks.post("/partner-callback", (req, res) => { res.json(req.body); });
