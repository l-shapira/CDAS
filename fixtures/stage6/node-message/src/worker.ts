import { Worker } from "bullmq";
import Stripe from "stripe";

const stripe = new Stripe(process.env.STRIPE_KEY as string);

// Message payload value reaches the sink without any bound check.
export const charges = new Worker("charges", async (job: any) => {
  const amount = Number(job.data.amount);
  await stripe.charges.create({ amount, currency: "usd" });
});

// An identifier-like message property feeds the amount field.
export const settlements = new Worker("settlements", async (job: any) => {
  await stripe.charges.create({ amount: job.data.accountId, currency: "usd" });
});
