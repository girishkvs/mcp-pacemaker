import fs from 'node:fs';
import { setTimeout as delay } from 'node:timers/promises';

const locked = ['EACCES', 'EBUSY', 'ENOTEMPTY', 'EPERM'];

// Servers run with the config's folder as their working directory, and Windows keeps that folder
// locked until the last such process is gone, which can be after the bridge itself has exited.
// rmSync's own maxRetries does not cover a locked working directory on Node 20 and 22.
export async function retryLocked(directory, remove, timeoutMs = 10000) {
  const started = Date.now();
  let blocked;
  for (;;) {
    try {
      remove();
      // Keep a trace: a passing retry would otherwise hide how often this happens in CI.
      if (blocked) console.error(`${directory} was locked for ${Date.now() - started} ms (${blocked.code})`);
      return;
    } catch (error) {
      if (!locked.includes(error.code)) throw error;
      blocked = error;
    }
    if (Date.now() - started >= timeoutMs) {
      throw new Error(`${directory} is still locked after ${timeoutMs} ms: ${blocked.message}`, { cause: blocked });
    }
    await delay(50);
  }
}

export function removeTree(directory, timeoutMs) {
  return retryLocked(directory, () => fs.rmSync(directory, { recursive: true, force: true }), timeoutMs);
}
