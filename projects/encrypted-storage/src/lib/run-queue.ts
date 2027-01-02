import type { RunAnswer, SyncRunOptions } from './backup/backup.types';

interface Waiting<T> {
  /** What the call asks for; null for one that is never shared. */
  key: string | null;
  promise: Promise<T>;
  start: () => Promise<void>;
  skip: () => void;
}

/**
 * Backup runs, one after another.
 *
 * A call made while another is going waits for it and then does its own work. It
 * is not answered with the run in progress: that one may have passed the file the
 * caller just changed, and knows nothing of the caller's options. Calls that wait
 * and ask for the same are one.
 */
export class RunQueue<T> {
  #waiting: Waiting<T>[] = [];
  #busy = false;

  /** `skipped` is what a call resolves with that never got to run. */
  constructor(private skipped: T) {}

  run(key: string | null, task: () => Promise<T>): Promise<T> {
    const same = key === null ? undefined : this.#waiting.find((w) => w.key === key);
    if (same) return same.promise;

    let start!: () => Promise<void>;
    let skip!: () => void;
    const promise = new Promise<T>((resolve, reject) => {
      start = () => task().then(resolve, reject);
      skip = () => resolve(this.skipped);
    });
    this.#waiting.push({ key, promise, start, skip });
    void this.#next();
    return promise;
  }

  /** Lets go of every call that is still waiting. They resolve at once, without running. */
  drop(): void {
    for (const waiting of this.#waiting.splice(0)) waiting.skip();
  }

  async #next(): Promise<void> {
    if (this.#busy) return;
    this.#busy = true;
    for (let call = this.#waiting.shift(); call; call = this.#waiting.shift()) await call.start();
    this.#busy = false;
  }
}

/**
 * The {@link RunQueue} key of a run: equal for two calls that ask for the same.
 * Two answers are only the same when they answer the same question.
 * Null with a `signal`, which stops the run of its own caller only.
 */
export function runKey(providerType: string | undefined, opts: SyncRunOptions, answer?: RunAnswer): string | null {
  if (opts.signal) return null;
  const { massDeletion, outgoingDeletion, limit, only } = opts;
  return JSON.stringify([
    providerType ?? null,
    massDeletion ?? null,
    outgoingDeletion ?? null,
    limit ? [String(limit.files), String(limit.bytes)] : null,
    only ?? null,
    massDeletion || outgoingDeletion ? answer?.asked ?? null : null,
  ]);
}
