import Stripe from "stripe";

const stripe = new Stripe(process.env.STRIPE_KEY as string);
interface Logger { info(msg: string): void }
interface Ctx { user: string }

// Object-shaped payment argument: every property of an options object at a financial sink is examined.
export function objectShaped(cents: number, currency: string, user: { id: string }) {
  return stripe.paymentIntents.create({ amount: cents, currency, customer: user.id, metadata: { note: "web", zorch: cents } });
}

// Renamed amount fields: a destructuring rename and a key the lexicon does not know.
export function renamed(order: { total: number; glarb: number }) {
  const { total: grand } = order;
  stripe.charges.create({ amount: grand, currency: "usd" });
  return stripe.refunds.create({ value: order.glarb });
}

// Local aliases: an options object built first, and a scalar alias of a property.
export function aliased(basket: { sum: number; frob: number }, note: string) {
  const payload = { sum: basket.sum, memo: note };
  stripe.charges.create(payload);
  const v = basket.frob;
  return stripe.transfers.create({ quux: v });
}

// Wrapper: only what the wrapper forwards to the sink is value-bearing at its callers; the logger and the
// request context never reach the sink.
export function sendThrough(opts: { sum: number; memo: string; unrelated: string }, logger: Logger, ctx: Ctx) {
  logger.info(`paying for ${ctx.user}`);
  return stripe.charges.create({ amount: opts.sum, description: opts.memo });
}
export function callsWrapper(s: number, m: string, u: string, log: Logger, req: Ctx) {
  return sendThrough({ sum: s, memo: m, unrelated: u }, log, req);
}

// Unresolved mappings: spread properties/arguments and computed keys cannot be enumerated statically.
export function unresolved(extra: Record<string, unknown>, k: string, args: [number, string], blorp: number) {
  stripe.charges.create({ ...extra, amount: blorp });
  stripe.payouts.create({ [k]: blorp });
  return settle(...args);
}
function settle(x: number, y: string) { return stripe.charges.create({ amount: x, description: y }); }

// Money-bearing database write: only lexicon-named values are value-bearing.
export function persist(repo: { save(x: object): void }, amount: number, note: string) {
  repo.save({ amount, note });
}

// A repository function named like a sink whose body reaches no known sink: it stays a sink by its name.
export function payVendor(fee: number, vendorRef: string) { return fetch(`https://vendor.example/pay/${vendorRef}?fee=${fee}`); }
export function usesNameOnly(f: number, ref: string) { return payVendor(f, ref); }
