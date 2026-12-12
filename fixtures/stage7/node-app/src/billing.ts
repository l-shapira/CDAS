export function chargeCard(amount: number): void {
  if (!Number.isFinite(amount)) throw new Error("bad amount");
}
