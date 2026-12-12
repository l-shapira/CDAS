import request from "supertest";
import app from "../src/app";

const total = 999;
it("lists", async () => { await request(app).get("/api/orders"); });
it("health", async () => { await request(app).get("/health"); });
it("unknown", async () => { await request(app).post("/nope"); void total; });
