import { describe, expect, it } from "vitest";
import { runDataflow } from "../src/index.js";
import { repoOf6 } from "./fixtures.js";

const NEST = `import { Controller, Post, Body, Query } from "@nestjs/common";
import Stripe from "stripe";
const stripe = new Stripe("k");
@Controller("pay")
export class PayController {
  @Post("nest")
  async pay(@Body() dto: { amount: number }, @Query("mode") mode: string) {
    await stripe.charges.create({ amount: dto.amount, currency: "usd" });
  }
}
`;

describe("Stage 6: NestJS parameter decorators", () => {
  it("treats @Body() parameters as request body origins", () => {
    const r = runDataflow(repoOf6("node-flow", { "src/nest.ts": NEST, "package.json": JSON.stringify({ name: "n", dependencies: { "@nestjs/common": "10.0.0", stripe: "17.0.0", express: "4.21.2" } }) }));
    const o = r.dataflow.flows.filter((f) => f.location.path === "src/nest.ts").flatMap((f) => f.origins);
    expect(o.map((x) => `${x.kind}:${x.channel}:${x.property}`)).toContain("REQUEST:body:amount");
  });
});
