export function readAmount(req: any): number {
  return Number(req.body.amount);
}
