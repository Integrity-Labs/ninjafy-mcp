/**
 * Single-use token ids.
 *
 * Ninjafy mints one token per request and the token id (`jti`) may be accepted
 * exactly once. The check and the record must be ATOMIC: two requests arriving
 * together with the same token must not both pass, so the interface is a
 * single claim operation that returns whether the caller won, never a
 * separate "have I seen this?" followed by a "remember this".
 *
 * HOW LONG TO KEEP A JTI. Until the token could no longer be accepted at all,
 * which is its `exp` plus whatever clock tolerance this server applies. Drop
 * it any earlier and a token becomes replayable in the gap between the id
 * being forgotten and the expiry being enforced.
 */

export interface JtiStore {
  /**
   * Record `jti` as used, if it is not already.
   *
   * @returns true when this caller claimed it, false when it was already used.
   */
  claim(jti: string, notUsableAfterMs: number): Promise<boolean>;
}

/**
 * In-memory store.
 *
 * SINGLE INSTANCE ONLY. This holds claimed ids in the memory of one process,
 * so it gives you no protection at all across several: behind a load balancer,
 * on a platform that runs more than one container, or on anything serverless
 * that may start a second instance, two replays can land on two instances and
 * both will pass. It is also emptied by a restart.
 *
 * A deployment with more than one instance needs a shared store with an atomic
 * conditional write. Redis `SET key value NX PX ttl` and a unique-constrained
 * database insert both give you exactly this interface. Implement `JtiStore`
 * against one of those and pass it in; do not scale this one out.
 */
export class InMemoryJtiStore implements JtiStore {
  private readonly used = new Map<string, number>();

  async claim(jti: string, notUsableAfterMs: number): Promise<boolean> {
    this.pruneExpired();
    if (this.used.has(jti)) return false;
    this.used.set(jti, notUsableAfterMs);
    return true;
  }

  private pruneExpired(now = Date.now()): void {
    for (const [jti, notUsableAfter] of this.used) {
      if (notUsableAfter <= now) this.used.delete(jti);
    }
  }
}
