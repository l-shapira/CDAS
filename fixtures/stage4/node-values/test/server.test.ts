import express from "express";
import Stripe from "stripe";

// A test that builds its own app: its routes are inventoried with origin "test", never mixed into production counts.
const testApp = express();
testApp.post("/test-only/charge", (_req, res) => { res.send("ok"); });

const stripe = new Stripe("sk_test");
it("charges", async () => { await stripe.charges.create({ amount: 100, wibble: 3 }); });
