import { RunQueue, runKey } from './run-queue';

describe('RunQueue', () => {
  const gate = () => {
    let open!: () => void;
    const opened = new Promise<void>((resolve) => (open = resolve));
    return { open, opened };
  };

  it('runs one task after another, also after one that failed', async () => {
    const queue = new RunQueue<string>('skipped');
    const log: string[] = [];
    const { open, opened } = gate();
    const a = queue.run('a', async () => {
      log.push('a starts');
      await opened;
      log.push('a fails');
      throw new Error('a');
    });
    const b = queue.run('b', async () => (log.push('b'), 'b'));
    open();

    await expect(a).rejects.toThrow('a');
    expect(await b).toBe('b');
    expect(log).toEqual(['a starts', 'a fails', 'b']);
  });

  it('shares a call that still waits, never the one that runs', async () => {
    const queue = new RunQueue<number>(0);
    let runs = 0;
    const { open, opened } = gate();
    const task = async () => (await opened, ++runs);
    const calls = [queue.run('x', task), queue.run('x', task), queue.run('x', task), queue.run(null, task), queue.run(null, task)];
    open();
    expect(await Promise.all(calls)).toEqual([1, 2, 2, 3, 4]);
  });

  it('drop resolves the waiting calls at once, without running them', async () => {
    const queue = new RunQueue<string>('skipped');
    const { open, opened } = gate();
    const first = queue.run('a', async () => (await opened, 'ran'));
    const task = vi.fn(async () => 'ran');
    const second = queue.run('b', task);
    queue.drop();
    expect(await second).toBe('skipped');
    open();
    expect(await first).toBe('ran');
    expect(task).not.toHaveBeenCalled();
  });

  it('gives equal calls one key, and every other difference a key of its own', () => {
    expect(runKey('google', { limit: { files: 1, bytes: 2 } })).toBe(runKey('google', { limit: { bytes: 2, files: 1 } }));
    expect(runKey('google', {})).toBe(runKey('google', { massDeletion: undefined }));
    const keys = [
      runKey(undefined, {}),
      runKey('google', {}),
      runKey('google', { massDeletion: 'keep' }),
      runKey('google', { outgoingDeletion: 'keep' }),
      runKey('google', { only: 'descriptor' }),
      runKey('google', { limit: { files: 1, bytes: 2 } }),
      runKey('google', { limit: { files: 2, bytes: 2 } }),
    ];
    expect(new Set(keys).size).toBe(keys.length);
    expect(runKey('google', { signal: new AbortController().signal })).toBeNull();
  });
});
