/** Time enters CDAS only through an injected Clock; readings are recorded as external variables (doc §54.3). */
export interface Clock {
  nowIso(): string;
}

export const systemClock: Clock = { nowIso: () => new Date().toISOString() };

/** Millisecond reading from the same system clock, for elapsed-time and deadline calculations. */
export function systemClockNowMs(): number {
  return Date.parse(systemClock.nowIso());
}

export function fixedClock(iso: string): Clock {
  return { nowIso: () => iso };
}

export interface ExternalVariable {
  name: string;
  value: string;
  source: "clock" | "env" | "tool" | "human";
}

/** Collects every uncontrolled input a run consumed so it can be bound into receipts. */
export class ExternalVariableLog {
  private readonly items: ExternalVariable[] = [];
  record(v: ExternalVariable): void {
    this.items.push(v);
  }
  list(): readonly ExternalVariable[] {
    return [...this.items].sort((a, b) => (a.name + a.value).localeCompare(b.name + b.value));
  }
}

export function recordedClock(inner: Clock, log: ExternalVariableLog, name = "clock.now"): Clock {
  return {
    nowIso() {
      const value = inner.nowIso();
      log.record({ name, value, source: "clock" });
      return value;
    },
  };
}
