import express from "express";
import Stripe from "stripe";
import { readAmount } from "./util";

const stripe = new Stripe(process.env.STRIPE_KEY as string);
const app = express();
const LIMITS = { max: 1000, min: 1 };

// Enclosing positive branch bounding both sides: ENFORCED_STATIC.
async function enclosing(req: any, res: any) {
  const amount = Number(req.body.amount);
  if (amount <= LIMITS.max && amount >= 0) {
    await stripe.charges.create({ amount, currency: "usd" });
  }
}

// Guard in the else branch of an out-of-range test.
async function elseBranch(req: any, res: any) {
  const amount = Number(req.body.amount);
  if (amount > LIMITS.max || amount < 0) {
    res.status(400).json({});
  } else {
    await stripe.charges.create({ amount, currency: "usd" });
  }
}

// Value is reassigned between the guard and the sink: the guard no longer applies.
async function mutated(req: any, res: any) {
  let amount = Number(req.body.amount);
  if (amount > LIMITS.max || amount < 0) throw new Error("range");
  amount = amount + Number(req.body.tip);
  await stripe.charges.create({ amount, currency: "usd" });
}

// The guard compares a value derived by multiplication: unit uncertain.
async function scaled(req: any, res: any) {
  const amount = Number(req.body.amount);
  const cents = amount * 100;
  if (cents > 100000 || cents < 0) throw new Error("range");
  await stripe.charges.create({ amount, currency: "usd" });
}

// A schema validator whose bounds are not statically evaluated.
declare const schema: { parse(v: unknown): number };
async function validated(req: any, res: any) {
  const amount = schema.parse(req.body.amount);
  await stripe.charges.create({ amount, currency: "usd" });
}

// Header read, ternary clamp is not a rejection.
async function header(req: any, res: any) {
  const amount = Number(req.get("x-amount"));
  const safe = amount > 1000 ? 1000 : amount;
  await stripe.charges.create({ amount: safe, currency: "usd" });
}

// Value read in another module through a relative import.
async function imported(req: any, res: any) {
  const amount = readAmount(req);
  await stripe.charges.create({ amount, currency: "usd" });
}

// Assertion-style call.
function invariant(cond: boolean, msg: string): void { if (!cond) throw new Error(msg); }
async function asserted(req: any, res: any) {
  const amount = Number(req.body.amount);
  invariant(amount <= LIMITS.max && amount >= 0, "range");
  await stripe.charges.create({ amount, currency: "usd" });
}

// A destructured request parameter.
async function destructured({ body }: any, res: any) {
  const amount = body.amount;
  await stripe.charges.create({ amount, currency: "usd" });
}

// A loop variable and a conditional expression give several origins.
async function several(req: any, res: any) {
  const base = req.query.flag ? req.body.amount : req.params.amount;
  await stripe.charges.create({ amount: base, currency: "usd" });
}

app.post("/e/enclosing", enclosing);
app.post("/e/else", elseBranch);
app.post("/e/mutated", mutated);
app.post("/e/scaled", scaled);
app.post("/e/validated", validated);
app.post("/e/header", header);
app.post("/e/imported", imported);
app.post("/e/asserted", asserted);
app.post("/e/destructured", destructured);
app.post("/e/several", several);
export default app;
