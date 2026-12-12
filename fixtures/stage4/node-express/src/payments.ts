import Stripe from "stripe";

const stripe = new Stripe(process.env.STRIPE_KEY as string);

export async function chargeCustomer(amount: number, orderId: string) {
  return stripe.charges.create({ amount, currency: "usd", description: orderId });
}

export const ledger = {
  post(entry: { account: string; amount: string }) { return entry; },
};

export function payZorkmids(zorkmids: number) {
  return charge(zorkmids);
}

function charge(value: number) { return stripe.charges.create({ amount: value, currency: "usd" }); }

export function checkout(order: { total: number }) { return submit(order.total); }
function submit(n: number) { return stripe.paymentIntents.create({ amount: n, currency: "usd" }); }

export function retry(maxRetries: number, totalitarian: string) { return { maxRetries, totalitarian }; }
