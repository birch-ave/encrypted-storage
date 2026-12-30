import { Injectable } from '@angular/core';

/**
 * One at a time: whoever reads a file of the open vault in order to write it
 * back.
 *
 * An app's save of `manifest.enc` and a sync both read the index, merge and
 * write it. Each keeps what the other wrote only if it reads after the other's
 * write, so the read and the write have to be one step. Without that, a sync
 * that read the index before a save and wrote after it dropped what the save
 * added.
 *
 * Not reentrant: a task that calls {@link run} again waits for itself.
 */
@Injectable({ providedIn: 'root' })
export class VaultWriteLock {
  #tail: Promise<unknown> = Promise.resolve();

  /** Runs `task` once every task before it has settled, and returns its result. */
  run<T>(task: () => Promise<T>): Promise<T> {
    const run = this.#tail.then(task, task);
    this.#tail = run.catch(() => {});
    return run;
  }
}
