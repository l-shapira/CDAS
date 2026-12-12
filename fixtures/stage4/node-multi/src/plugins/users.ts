export default async function userRoutes(fastify: any) {
  fastify.get("/", async () => []);
  fastify.get("/:id", { schema: {} }, async (req: any) => ({ id: req.params.id }));
}
