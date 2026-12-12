export default function registerAdmin(app: any) {
  app.delete("/admin/cache", (_req: unknown, res: any) => res.end());
}
