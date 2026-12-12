import express from "express";
import Stripe from "stripe";

const stripe = new Stripe(process.env.STRIPE_KEY as string);
const app = express();
const CEILING = 50000;
const LOOSE = 90000;

// Both bounds, early exit that returns: ENFORCED_STATIC.
async function payOk(req: any, res: any) {
  const amount = Number(req.body.amount);
  if (amount > CEILING || amount < 0) return res.status(400).json({ error: "range" });
  await stripe.charges.create({ amount, currency: "usd" });
  res.json({ ok: true });
}

// No check at all: MISSING.
async function payMissing(req: any, res: any) {
  const amount = req.body.amount;
  await stripe.charges.create({ amount, currency: "usd" });
  res.json({ ok: true });
}

// The check answers 400 but does not return: NOT_DOMINATING.
async function payFallsThrough(req: any, res: any) {
  const amount = Number(req.body.amount);
  if (amount > CEILING) {
    res.status(400).json({ error: "range" });
  }
  await stripe.charges.create({ amount, currency: "usd" });
}

// Only the upper bound: ONE_SIDED.
async function payUpperOnly(req: any, res: any) {
  const amount = Number(req.body.amount);
  if (amount > CEILING) throw new Error("range");
  await stripe.charges.create({ amount, currency: "usd" });
}

// Ceiling above the declared hard max: WEAKER_THAN_HARD.
async function payLoose(req: any, res: any) {
  const amount = Number(req.body.amount);
  if (amount > LOOSE || amount < 0) throw new Error("range");
  await stripe.charges.create({ amount, currency: "usd" });
}

// Approval can satisfy the ceiling check: APPROVAL_BYPASS.
async function payApproved(req: any, res: any) {
  const amount = Number(req.body.amount);
  const approved = Boolean(req.body.approved);
  if (amount > CEILING && !approved) throw new Error("needs approval");
  if (amount < 0) throw new Error("range");
  await stripe.charges.create({ amount, currency: "usd" });
}

// A repository guard function that throws out of range: ENFORCED_STATIC through the call.
function assertInRange(value: number) {
  if (value > CEILING) throw new Error("range");
  if (value < 0) throw new Error("range");
}
async function payViaGuardFunction(req: any, res: any) {
  const amount = Number(req.body.amount);
  assertInRange(amount);
  await stripe.charges.create({ amount, currency: "usd" });
}

// An identifier-like request property drives the money field: field transposition.
async function payTransposed(req: any, res: any) {
  await stripe.charges.create({ amount: req.body.accountId, currency: "usd" });
}

// Wrapper: the guard is in the handler, the sink is inside the repository function.
function chargeIt(cents: number) {
  return stripe.charges.create({ amount: cents, currency: "usd" });
}
async function payWrapped(req: any, res: any) {
  const total = Number(req.body.total);
  if (total > CEILING || total < 0) throw new Error("range");
  await chargeIt(total);
}
async function payWrappedMissing(req: any, res: any) {
  const total = Number(req.body.total);
  await chargeIt(total);
}

// Value taken from an unresolved call: provenance unknown.
async function payFromDb(req: any, res: any, db: any) {
  const price = await db.lookupPrice(req.body.sku);
  await stripe.charges.create({ amount: price, currency: "usd" });
}

// Constant amount.
async function payFixed(req: any, res: any) {
  const amount = 500;
  await stripe.charges.create({ amount, currency: "usd" });
}

app.post("/pay/ok", payOk);
app.post("/pay/missing", payMissing);
app.post("/pay/falls-through", payFallsThrough);
app.post("/pay/upper-only", payUpperOnly);
app.post("/pay/loose", payLoose);
app.post("/pay/approved", payApproved);
app.post("/pay/guard-function", payViaGuardFunction);
app.post("/pay/transposed", payTransposed);
app.post("/pay/wrapped", payWrapped);
app.post("/pay/wrapped-missing", payWrappedMissing);
app.post("/pay/from-db", payFromDb);
app.post("/pay/fixed", payFixed);
export default app;
